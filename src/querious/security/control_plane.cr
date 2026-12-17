require "file_utils"
require "json"
require "random/secure"
require "querious-engine"
require "./tenant_context"
require "./auth_provider"
require "./quota"
require "./audit_log"

module Querious
  module Security
    # Raised on invalid or conflicting control-plane operations (e.g., duplicate tenant,
    # missing tenant/key, or rotating an already-revoked key).
    class ControlPlaneError < Querious::Error
    end

    # Persistence abstraction for dynamic multi-tenant control-plane state.
    # Implementations may store state in memory, local files, or shared object storage.
    abstract class ControlPlaneBackend
      abstract def read_state : Bytes?
      abstract def write_state(data : Bytes) : Nil
    end

    # Thread-safe in-memory control-plane backend (default for tests and single-node setups).
    class MemoryControlPlaneBackend < ControlPlaneBackend
      @mutex = Mutex.new
      @state : Bytes? = nil

      def read_state : Bytes?
        @mutex.synchronize { @state.try(&.dup) }
      end

      def write_state(data : Bytes) : Nil
        copy = data.dup
        @mutex.synchronize { @state = copy }
      end
    end

    # Crash-safe file-backed control-plane backend using temp-file + fsync + atomic rename.
    class FileControlPlaneBackend < ControlPlaneBackend
      getter path : String

      @mutex = Mutex.new

      def initialize(@path : String)
      end

      def read_state : Bytes?
        @mutex.synchronize do
          return nil unless File.exists?(@path)
          File.read(@path).to_slice
        end
      end

      def write_state(data : Bytes) : Nil
        @mutex.synchronize do
          dir = File.dirname(@path)
          FileUtils.mkdir_p(dir) unless dir.empty? || dir == "."

          tmp_path = "#{@path}.tmp.#{Process.pid}.#{Random::Secure.hex(6)}"
          begin
            File.open(tmp_path, "wb") do |file|
              file.write(data)
              file.flush
              file.fsync
            end
            File.rename(tmp_path, @path)
          rescue ex
            File.delete?(tmp_path)
            raise ex
          end
        end
      end
    end

    # Lifecycle status of a managed tenant.
    enum TenantStatus
      Active
      Suspended
    end

    # Persistent per-tenant metadata, lifecycle status, retention override, and quota override.
    struct TenantRecord
      include JSON::Serializable

      getter tenant_id : String
      getter display_name : String
      getter status : TenantStatus
      getter retention_seconds : Int64?
      getter quota_override : TenantQuota?
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter created_at : Time
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter updated_at : Time

      def initialize(
        @tenant_id : String,
        @display_name : String,
        @status : TenantStatus = TenantStatus::Active,
        @retention_seconds : Int64? = nil,
        @quota_override : TenantQuota? = nil,
        @created_at : Time = Time.utc,
        @updated_at : Time = Time.utc,
      )
      end

      def active? : Bool
        @status.active?
      end

      def suspended? : Bool
        @status.suspended?
      end

      def retention : Time::Span?
        @retention_seconds.try(&.seconds)
      end
    end

    # Persistent metadata for a managed API key. Raw secrets are NEVER stored or serialized —
    # only the non-sensitive `key_prefix` and SHA-256 hex digest `key_hash`.
    struct ManagedApiKey
      include JSON::Serializable

      getter key_id : String
      getter tenant_id : String
      getter name : String
      getter key_prefix : String
      getter key_hash : String
      getter roles : Array(Role)
      getter scopes : Array(String)
      getter? trusted_tenant_header : Bool
      getter project_id : String = "default"
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter created_at : Time
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter expires_at : Time?
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter revoked_at : Time?
      getter rotated_from : String?

      def initialize(
        @key_id : String,
        @tenant_id : String,
        @name : String,
        @key_prefix : String,
        @key_hash : String,
        @roles : Array(Role),
        @scopes : Array(String) = [] of String,
        @trusted_tenant_header : Bool = false,
        @project_id : String = "default",
        @created_at : Time = Time.utc,
        @expires_at : Time? = nil,
        @revoked_at : Time? = nil,
        @rotated_from : String? = nil,
      )
      end

      def revoked? : Bool
        !@revoked_at.nil?
      end

      def expired?(now : Time = Time.utc) : Bool
        if exp = @expires_at
          now >= exp
        else
          false
        end
      end

      def active?(now : Time = Time.utc) : Bool
        !revoked? && !expired?(now)
      end

      def to_hashed_entry : HashedApiKeyEntry
        role_set = Set(Role).new
        @roles.each { |r| role_set.add(r) }
        scope_set = Set(String).new
        @scopes.each { |s| scope_set.add(s) }

        HashedApiKeyEntry.new(
          key_id: @key_id,
          key_hash: @key_hash,
          tenant_id: @tenant_id,
          roles: role_set,
          project_id: @project_id,
          principal: "apikey:#{@key_id}",
          scopes: scope_set,
          trusted_tenant_header: @trusted_tenant_header,
          expires_at: @expires_at,
        )
      end
    end

    # Internal JSON envelope persisted via `ControlPlaneBackend`.
    private struct ControlPlaneState
      include JSON::Serializable

      getter version : Int32 = 1
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter updated_at : Time
      getter tenants : Hash(String, TenantRecord)
      getter api_keys : Hash(String, ManagedApiKey)

      def initialize(
        @tenants : Hash(String, TenantRecord),
        @api_keys : Hash(String, ManagedApiKey),
        @updated_at : Time = Time.utc,
        @version : Int32 = 1,
      )
      end
    end

    # Thread-safe dynamic control-plane store managing tenants, per-tenant retention
    # and quota overrides, and hashed API key lifecycles (create, rotate with optional
    # grace period, revoke). Automatically syncs active keys into `AuthProvider` and
    # quota overrides into `QuotaEnforcer`, and records all mutations in `AuditLog`.
    class ControlPlaneStore
      SECRET_PREFIX = "sqk_"

      getter backend : ControlPlaneBackend
      getter auth_provider : AuthProvider?
      getter quota_enforcer : QuotaEnforcer?
      getter audit_log : AuditLog?

      @mutex = Mutex.new
      @tenants = {} of String => TenantRecord
      @api_keys = {} of String => ManagedApiKey

      def initialize(
        @backend : ControlPlaneBackend = MemoryControlPlaneBackend.new,
        @auth_provider : AuthProvider? = nil,
        @quota_enforcer : QuotaEnforcer? = nil,
        @audit_log : AuditLog? = nil,
      )
        reload!
      end

      # --- Tenant CRUD ---

      def create_tenant(
        tenant_id : String,
        display_name : String = "",
        retention_seconds : Int64? = nil,
        quota_override : TenantQuota? = nil,
        status : TenantStatus = TenantStatus::Active,
        actor : String = "system",
        now : Time = Time.utc,
      ) : TenantRecord
        tid = tenant_id.strip
        raise ArgumentError.new("tenant_id cannot be empty") if tid.empty?
        if ret = retention_seconds
          raise ArgumentError.new("retention_seconds must be positive") if ret <= 0_i64
        end

        ts = now.to_utc
        rec = TenantRecord.new(
          tenant_id: tid,
          display_name: display_name.strip.empty? ? tid : display_name.strip,
          status: status,
          retention_seconds: retention_seconds,
          quota_override: quota_override,
          created_at: ts,
          updated_at: ts,
        )

        @mutex.synchronize do
          if @tenants.has_key?(tid)
            raise ControlPlaneError.new("Tenant #{tid.inspect} already exists")
          end
          @tenants[tid] = rec
          persist_unlocked!(ts)
          sync_to_runtime_unlocked!(ts)
        end

        audit(
          action: "tenant.create",
          actor: actor,
          tenant_id: tid,
          resource: "tenant:#{tid}",
          details: {"status" => status.to_s.downcase},
          timestamp: ts,
        )
        rec
      end

      def get_tenant(tenant_id : String) : TenantRecord?
        @mutex.synchronize { @tenants[tenant_id]? }
      end

      def list_tenants(status : TenantStatus? = nil) : Array(TenantRecord)
        @mutex.synchronize do
          list = if st = status
                   @tenants.values.select { |t| t.status == st }
                 else
                   @tenants.values
                 end
          list.sort_by!(&.tenant_id)
        end
      end

      def update_tenant(
        tenant_id : String,
        display_name : String? = nil,
        retention_seconds : Int64? = nil,
        clear_retention : Bool = false,
        quota_override : TenantQuota? = nil,
        clear_quota : Bool = false,
        status : TenantStatus? = nil,
        actor : String = "system",
        now : Time = Time.utc,
      ) : TenantRecord
        if ret = retention_seconds
          raise ArgumentError.new("retention_seconds must be positive") if ret <= 0_i64
        end

        ts = now.to_utc
        updated = @mutex.synchronize do
          existing = @tenants[tenant_id]?
          raise ControlPlaneError.new("Tenant #{tenant_id.inspect} not found") unless existing

          new_display = display_name ? display_name.strip : existing.display_name
          new_display = existing.tenant_id if new_display.empty?

          new_retention = if clear_retention
                            nil
                          elsif retention_seconds
                            retention_seconds
                          else
                            existing.retention_seconds
                          end

          new_quota = if clear_quota
                        nil
                      elsif quota_override
                        quota_override
                      else
                        existing.quota_override
                      end

          new_status = status || existing.status

          rec = TenantRecord.new(
            tenant_id: existing.tenant_id,
            display_name: new_display,
            status: new_status,
            retention_seconds: new_retention,
            quota_override: new_quota,
            created_at: existing.created_at,
            updated_at: ts,
          )
          @tenants[tenant_id] = rec
          persist_unlocked!(ts)
          sync_to_runtime_unlocked!(ts)
          rec
        end

        audit(
          action: "tenant.update",
          actor: actor,
          tenant_id: tenant_id,
          resource: "tenant:#{tenant_id}",
          details: {"status" => updated.status.to_s.downcase},
          timestamp: ts,
        )
        updated
      end

      def suspend_tenant(tenant_id : String, actor : String = "system", now : Time = Time.utc) : TenantRecord
        update_tenant(tenant_id, status: TenantStatus::Suspended, actor: actor, now: now)
      end

      def activate_tenant(tenant_id : String, actor : String = "system", now : Time = Time.utc) : TenantRecord
        update_tenant(tenant_id, status: TenantStatus::Active, actor: actor, now: now)
      end

      def delete_tenant(tenant_id : String, actor : String = "system", now : Time = Time.utc) : Bool
        ts = now.to_utc
        deleted = @mutex.synchronize do
          return false unless @tenants.delete(tenant_id)
          @api_keys.reject! { |_, k| k.tenant_id == tenant_id }
          persist_unlocked!(ts)
          sync_to_runtime_unlocked!(ts)
          true
        end

        if deleted
          audit(
            action: "tenant.delete",
            actor: actor,
            tenant_id: tenant_id,
            resource: "tenant:#{tenant_id}",
            timestamp: ts,
          )
        end
        deleted
      end

      def tenant_retention(tenant_id : String) : Time::Span?
        @mutex.synchronize do
          @tenants[tenant_id]?.try(&.retention)
        end
      end

      # --- API Key Lifecycle ---

      def create_api_key(
        tenant_id : String,
        name : String,
        roles : Enumerable(Role),
        scopes : Enumerable(String) = [] of String,
        trusted_tenant_header : Bool = false,
        project_id : String = "default",
        expires_at : Time? = nil,
        actor : String = "system",
        now : Time = Time.utc,
      ) : {ManagedApiKey, String}
        key_name = name.strip
        raise ArgumentError.new("API key name cannot be empty") if key_name.empty?

        role_list = roles.to_a.uniq
        scope_list = scopes.to_a.uniq
        ts = now.to_utc

        key_id = "key_#{Random::Secure.hex(8)}"
        raw_secret = "#{SECRET_PREFIX}#{Random::Secure.hex(24)}"
        key_prefix = raw_secret[0, 12]
        key_hash = AuthProvider.hash_api_key(raw_secret)

        managed = ManagedApiKey.new(
          key_id: key_id,
          tenant_id: tenant_id,
          name: key_name,
          key_prefix: key_prefix,
          key_hash: key_hash,
          roles: role_list,
          scopes: scope_list,
          trusted_tenant_header: trusted_tenant_header,
          project_id: project_id,
          created_at: ts,
          expires_at: expires_at.try(&.to_utc),
          revoked_at: nil,
          rotated_from: nil,
        )

        @mutex.synchronize do
          unless @tenants.has_key?(tenant_id)
            raise ControlPlaneError.new("Tenant #{tenant_id.inspect} not found")
          end
          @api_keys[key_id] = managed
          persist_unlocked!(ts)
          sync_to_runtime_unlocked!(ts)
        end

        audit(
          action: "key.create",
          actor: actor,
          tenant_id: tenant_id,
          resource: "apikey:#{key_id}",
          details: {"name" => key_name, "prefix" => key_prefix},
          timestamp: ts,
        )

        {managed, raw_secret}
      end

      def list_api_keys(tenant_id : String? = nil) : Array(ManagedApiKey)
        @mutex.synchronize do
          keys = if tid = tenant_id
                   @api_keys.values.select { |k| k.tenant_id == tid }
                 else
                   @api_keys.values
                 end
          keys.sort_by! { |k| {k.created_at, k.key_id} }
        end
      end

      def get_api_key(key_id : String) : ManagedApiKey?
        @mutex.synchronize { @api_keys[key_id]? }
      end

      def revoke_api_key(key_id : String, actor : String = "system", now : Time = Time.utc) : ManagedApiKey
        ts = now.to_utc
        revoked = @mutex.synchronize do
          existing = @api_keys[key_id]?
          raise ControlPlaneError.new("API key #{key_id.inspect} not found") unless existing

          if existing.revoked?
            existing
          else
            updated = ManagedApiKey.new(
              key_id: existing.key_id,
              tenant_id: existing.tenant_id,
              name: existing.name,
              key_prefix: existing.key_prefix,
              key_hash: existing.key_hash,
              roles: existing.roles,
              scopes: existing.scopes,
              trusted_tenant_header: existing.trusted_tenant_header?,
              project_id: existing.project_id,
              created_at: existing.created_at,
              expires_at: existing.expires_at,
              revoked_at: ts,
              rotated_from: existing.rotated_from,
            )
            @api_keys[key_id] = updated
            persist_unlocked!(ts)
            sync_to_runtime_unlocked!(ts)
            updated
          end
        end

        audit(
          action: "key.revoke",
          actor: actor,
          tenant_id: revoked.tenant_id,
          resource: "apikey:#{key_id}",
          timestamp: ts,
        )
        revoked
      end

      # Rotates an existing API key by issuing a fresh secret with `rotated_from: key_id`.
      # If `grace_period` is positive, the old key remains valid until `now + grace_period`;
      # otherwise the old key is revoked immediately.
      def rotate_api_key(
        key_id : String,
        grace_period : Time::Span? = nil,
        actor : String = "system",
        now : Time = Time.utc,
      ) : {ManagedApiKey, String}
        ts = now.to_utc
        new_key_id = "key_#{Random::Secure.hex(8)}"
        raw_secret = "#{SECRET_PREFIX}#{Random::Secure.hex(24)}"
        key_prefix = raw_secret[0, 12]
        key_hash = AuthProvider.hash_api_key(raw_secret)

        new_key = @mutex.synchronize do
          existing = @api_keys[key_id]?
          raise ControlPlaneError.new("API key #{key_id.inspect} not found") unless existing
          raise ControlPlaneError.new("Cannot rotate revoked API key #{key_id.inspect}") if existing.revoked?

          old_updated = if grace_period && grace_period > Time::Span.zero
                          grace_exp = ts + grace_period
                          effective_exp = if prev_exp = existing.expires_at
                                            prev_exp < grace_exp ? prev_exp : grace_exp
                                          else
                                            grace_exp
                                          end
                          ManagedApiKey.new(
                            key_id: existing.key_id,
                            tenant_id: existing.tenant_id,
                            name: existing.name,
                            key_prefix: existing.key_prefix,
                            key_hash: existing.key_hash,
                            roles: existing.roles,
                            scopes: existing.scopes,
                            trusted_tenant_header: existing.trusted_tenant_header?,
                            project_id: existing.project_id,
                            created_at: existing.created_at,
                            expires_at: effective_exp,
                            revoked_at: nil,
                            rotated_from: existing.rotated_from,
                          )
                        else
                          ManagedApiKey.new(
                            key_id: existing.key_id,
                            tenant_id: existing.tenant_id,
                            name: existing.name,
                            key_prefix: existing.key_prefix,
                            key_hash: existing.key_hash,
                            roles: existing.roles,
                            scopes: existing.scopes,
                            trusted_tenant_header: existing.trusted_tenant_header?,
                            project_id: existing.project_id,
                            created_at: existing.created_at,
                            expires_at: existing.expires_at,
                            revoked_at: ts,
                            rotated_from: existing.rotated_from,
                          )
                        end

          replacement = ManagedApiKey.new(
            key_id: new_key_id,
            tenant_id: existing.tenant_id,
            name: existing.name,
            key_prefix: key_prefix,
            key_hash: key_hash,
            roles: existing.roles.dup,
            scopes: existing.scopes.dup,
            trusted_tenant_header: existing.trusted_tenant_header?,
            project_id: existing.project_id,
            created_at: ts,
            expires_at: nil,
            revoked_at: nil,
            rotated_from: existing.key_id,
          )

          @api_keys[key_id] = old_updated
          @api_keys[new_key_id] = replacement
          persist_unlocked!(ts)
          sync_to_runtime_unlocked!(ts)
          replacement
        end

        details = {
          "old_key_id" => key_id,
          "new_key_id" => new_key_id,
        }
        if grace_period && grace_period > Time::Span.zero
          details["grace_seconds"] = grace_period.total_seconds.to_i64.to_s
        end

        audit(
          action: "key.rotate",
          actor: actor,
          tenant_id: new_key.tenant_id,
          resource: "apikey:#{new_key_id}",
          details: details,
          timestamp: ts,
        )

        {new_key, raw_secret}
      end

      # Pushes active keys (excluding suspended tenants, revoked keys, and already-expired keys)
      # into `AuthProvider` and tenant quota overrides into `QuotaEnforcer`.
      def sync_to_runtime!(now : Time = Time.utc) : Nil
        @mutex.synchronize do
          sync_to_runtime_unlocked!(now.to_utc)
        end
      end

      # Reloads the latest state snapshot from `@backend` and re-syncs into runtime
      # `AuthProvider` and `QuotaEnforcer` so cluster nodes converge without restarts.
      def reload!(now : Time = Time.utc) : Nil
        raw = @backend.read_state
        @mutex.synchronize do
          if raw && !raw.empty?
            parsed = ControlPlaneState.from_json(String.new(raw))
            @tenants = parsed.tenants
            @api_keys = parsed.api_keys
          else
            @tenants.clear
            @api_keys.clear
          end
          sync_to_runtime_unlocked!(now.to_utc)
        end
      end

      private def persist_unlocked!(ts : Time) : Nil
        snapshot = ControlPlaneState.new(
          tenants: @tenants,
          api_keys: @api_keys,
          updated_at: ts,
        )
        @backend.write_state(snapshot.to_json.to_slice)
      end

      private def sync_to_runtime_unlocked!(now : Time) : Nil
        if auth = @auth_provider
          active_entries = [] of HashedApiKeyEntry
          @api_keys.each_value do |key|
            next unless key.active?(now)
            tenant = @tenants[key.tenant_id]?
            next unless tenant && tenant.active?
            active_entries << key.to_hashed_entry
          end
          auth.replace_managed_api_keys(active_entries)
        end

        if quota = @quota_enforcer
          overrides = {} of String => QuotaConfig
          @tenants.each do |tid, rec|
            if q = rec.quota_override
              overrides[tid] = q
            end
          end
          quota.replace_tenant_quotas(overrides)
        end
      end

      private def audit(
        action : String,
        actor : String,
        tenant_id : String,
        resource : String,
        outcome : String = "success",
        details : Hash(String, String) = {} of String => String,
        timestamp : Time = Time.utc,
      ) : Nil
        if log = @audit_log
          log.record(
            action: action,
            actor: actor,
            tenant_id: tenant_id,
            resource: resource,
            outcome: outcome,
            details: details,
            timestamp: timestamp,
          )
        end
      end
    end
  end
end
