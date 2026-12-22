require "json"
require "set"
require "sync"
require "querious-engine"

module Querious
  module Security
    # Structured quota violation error carrying `retry_after_seconds` so HTTP
    # servers can emit `429 Too Many Requests` + `Retry-After` and gRPC/Flight
    # servers can return `RESOURCE_EXHAUSTED` (status code 8).
    class QuotaExceededError < Querious::Error
      GRPC_RESOURCE_EXHAUSTED =   8
      HTTP_TOO_MANY_REQUESTS  = 429

      getter tenant_id : String
      getter resource : String
      getter retry_after_seconds : Int32
      getter limit : Int64
      getter current : Int64

      def initialize(
        @tenant_id : String,
        @resource : String,
        message : String,
        @retry_after_seconds : Int32 = 1,
        @limit : Int64 = 0_i64,
        @current : Int64 = 0_i64,
      )
        super(message)
      end

      def http_status_code : Int32
        HTTP_TOO_MANY_REQUESTS
      end

      def grpc_status_code : Int32
        GRPC_RESOURCE_EXHAUSTED
      end
    end

    # Per-tenant resource quota limits. Zero (`0`) means unlimited for that dimension.
    struct QuotaConfig
      include JSON::Serializable

      getter ingest_bytes_per_sec : Int64 = 0_i64
      getter ingest_bytes_burst : Int64 = 0_i64
      getter ingest_events_per_sec : Int64 = 0_i64
      getter ingest_events_burst : Int64 = 0_i64
      getter max_active_series : Int64 = 0_i64
      getter max_concurrent_queries : Int32 = 0
      getter max_query_memory_bytes : Int64 = 0_i64
      getter max_query_scan_bytes : Int64 = 0_i64

      def initialize(
        @ingest_bytes_per_sec : Int64 = 0_i64,
        ingest_bytes_burst : Int64 = 0_i64,
        @ingest_events_per_sec : Int64 = 0_i64,
        ingest_events_burst : Int64 = 0_i64,
        @max_active_series : Int64 = 0_i64,
        @max_concurrent_queries : Int32 = 0,
        @max_query_memory_bytes : Int64 = 0_i64,
        @max_query_scan_bytes : Int64 = 0_i64,
      )
        @ingest_bytes_burst = ingest_bytes_burst > 0_i64 ? ingest_bytes_burst : @ingest_bytes_per_sec
        @ingest_events_burst = ingest_events_burst > 0_i64 ? ingest_events_burst : @ingest_events_per_sec
      end

      def after_initialize : Nil
        @ingest_bytes_burst = @ingest_bytes_per_sec if @ingest_bytes_burst <= 0_i64
        @ingest_events_burst = @ingest_events_per_sec if @ingest_events_burst <= 0_i64
      end
    end

    alias TenantQuota = QuotaConfig

    # Token-bucket rate limiter with monotonic refill and Retry-After estimation.
    class TokenBucket
      getter rate_per_sec : Float64
      getter capacity : Float64

      @tokens : Float64
      @last_refill : Time::Instant

      def initialize(rate_per_sec : Int64, capacity : Int64 = rate_per_sec)
        @rate_per_sec = rate_per_sec.to_f64
        @capacity = Math.max(capacity, rate_per_sec).to_f64
        @tokens = @capacity
        @last_refill = Time.instant
      end

      # Attempts to consume `amount` tokens. Returns `{true, 0}` on success or
      # `{false, retry_after_seconds}` when throttled.
      def try_consume(amount : Int64, now : Time::Instant = Time.instant) : {Bool, Int32}
        return {true, 0} if amount <= 0_i64 || @rate_per_sec <= 0.0

        refill(now)
        need = amount.to_f64
        if @tokens >= need
          @tokens -= need
          {true, 0}
        else
          deficit = need - @tokens
          wait_sec = (deficit / @rate_per_sec).ceil.to_i32
          {false, Math.max(wait_sec, 1)}
        end
      end

      def available(now : Time::Instant = Time.instant) : Float64
        refill(now)
        @tokens
      end

      private def refill(now : Time::Instant) : Nil
        elapsed = now - @last_refill
        secs = elapsed.total_seconds
        if secs > 0.0
          @tokens = Math.min(@capacity, @tokens + secs * @rate_per_sec)
          @last_refill = now
        end
      end
    end

    # RAII-style permit for an active query concurrency slot.
    class QueryPermit
      getter tenant_id : String

      @enforcer : QuotaEnforcer
      @released = Atomic(Bool).new(false)

      def initialize(@enforcer : QuotaEnforcer, @tenant_id : String)
      end

      def release : Nil
        return if @released.swap(true)
        @enforcer.release_query_slot(@tenant_id)
      end
    end

    # Thread-safe multi-tenant quota enforcer for:
    # - Ingest rate limits (bytes/sec and events/sec token buckets)
    # - Active metric series cardinality caps
    # - Query concurrency semaphores
    # - Per-query memory and scan-byte budgets
    class QuotaEnforcer
      private class TenantState
        property bytes_bucket : TokenBucket?
        property events_bucket : TokenBucket?
        property active_series : Set(UInt64)
        property active_queries : Int32
        property config : QuotaConfig
        property effective_bytes_rate : Int64 = 0_i64
        property effective_events_rate : Int64 = 0_i64

        def initialize(@config : QuotaConfig, cluster_node_count : Int32 = 1)
          @active_series = Set(UInt64).new
          @active_queries = 0
          reconfigure(@config, cluster_node_count)
        end

        def reconfigure(new_cfg : QuotaConfig, cluster_node_count : Int32 = 1) : Nil
          @config = new_cfg
          @effective_bytes_rate = QuotaEnforcer.scale_limit(new_cfg.ingest_bytes_per_sec, cluster_node_count)
          eff_bytes_burst = QuotaEnforcer.scale_limit(new_cfg.ingest_bytes_burst, cluster_node_count)
          @effective_events_rate = QuotaEnforcer.scale_limit(new_cfg.ingest_events_per_sec, cluster_node_count)
          eff_events_burst = QuotaEnforcer.scale_limit(new_cfg.ingest_events_burst, cluster_node_count)
          @bytes_bucket = @effective_bytes_rate > 0 ? TokenBucket.new(@effective_bytes_rate, eff_bytes_burst) : nil
          @events_bucket = @effective_events_rate > 0 ? TokenBucket.new(@effective_events_rate, eff_events_burst) : nil
        end
      end

      getter default_config : QuotaConfig

      @mutex = Sync::Mutex.new
      @cluster_node_count = Atomic(Int32).new(1)
      @tenant_configs = {} of String => QuotaConfig
      @states = {} of String => TenantState

      def initialize(@default_config : QuotaConfig = QuotaConfig.new, cluster_node_count : Int32 = 1)
        @cluster_node_count.set(Math.max(1, cluster_node_count))
      end

      # Scales a global quota limit across `nodes` active cluster nodes using
      # integer ceiling division `ceil(limit / nodes)`. Zero/negative means unlimited.
      protected def self.scale_limit(limit : Int64, nodes : Int32) : Int64
        return 0_i64 if limit <= 0_i64
        n = Math.max(1, nodes).to_i64
        (limit + n - 1_i64) // n
      end

      protected def self.scale_limit(limit : Int32, nodes : Int32) : Int32
        return 0 if limit <= 0
        n = Math.max(1, nodes)
        (limit + n - 1) // n
      end

      def cluster_node_count : Int32
        @cluster_node_count.get
      end

      def cluster_node_count=(n : Int32) : Int32
        set_cluster_node_count(n)
      end

      # Atomically updates the active cluster node count (>= 1) and rescales
      # all active tenant rate-limit token buckets to `ceil(limit / n)`.
      def set_cluster_node_count(n : Int32) : Int32
        nodes = Math.max(1, n)
        @mutex.synchronize do
          prev = @cluster_node_count.swap(nodes)
          if prev != nodes
            @states.each_value { |st| st.reconfigure(st.config, nodes) }
          end
        end
        nodes
      end

      def set_tenant_quota(tenant_id : String, config : QuotaConfig) : Nil
        @mutex.synchronize do
          @tenant_configs[tenant_id] = config
          if st = @states[tenant_id]?
            st.reconfigure(config, @cluster_node_count.get)
          end
        end
      end

      def remove_tenant_quota(tenant_id : String) : Nil
        @mutex.synchronize do
          @tenant_configs.delete(tenant_id)
          if st = @states[tenant_id]?
            st.reconfigure(@default_config, @cluster_node_count.get)
          end
        end
      end

      def replace_tenant_quotas(configs : Hash(String, QuotaConfig)) : Nil
        @mutex.synchronize do
          @tenant_configs = configs.dup
          nodes = @cluster_node_count.get
          @states.each do |tid, st|
            st.reconfigure(@tenant_configs[tid]? || @default_config, nodes)
          end
        end
      end

      def quota_for(tenant_id : String) : QuotaConfig
        @mutex.synchronize do
          @tenant_configs[tenant_id]? || @default_config
        end
      end

      # Checks and consumes ingest byte and event token buckets for `tenant_id`.
      def check_ingest!(
        tenant_id : String,
        bytes : Int64 = 0_i64,
        events : Int64 = 0_i64,
        now : Time::Instant = Time.instant,
      ) : Nil
        @mutex.synchronize do
          st = state_for_unlocked(tenant_id)

          if bytes > 0_i64 && (bb = st.bytes_bucket)
            # Check both buckets before mutating when possible; peek bytes first.
            if events > 0_i64 && (eb = st.events_bucket)
              if eb.available(now) < events.to_f64
                deficit = events.to_f64 - eb.available(now)
                retry_after = Math.max((deficit / eb.rate_per_sec).ceil.to_i32, 1)
                raise QuotaExceededError.new(
                  tenant_id: tenant_id,
                  resource: "ingest_events",
                  message: "Tenant #{tenant_id} exceeded ingest events/sec quota (#{st.effective_events_rate}/s)",
                  retry_after_seconds: retry_after,
                  limit: st.effective_events_rate,
                  current: events,
                )
              end
            end

            ok, retry_after = bb.try_consume(bytes, now)
            unless ok
              raise QuotaExceededError.new(
                tenant_id: tenant_id,
                resource: "ingest_bytes",
                message: "Tenant #{tenant_id} exceeded ingest bytes/sec quota (#{st.effective_bytes_rate} B/s)",
                retry_after_seconds: retry_after,
                limit: st.effective_bytes_rate,
                current: bytes,
              )
            end
          end

          if events > 0_i64 && (eb = st.events_bucket)
            ok, retry_after = eb.try_consume(events, now)
            unless ok
              raise QuotaExceededError.new(
                tenant_id: tenant_id,
                resource: "ingest_events",
                message: "Tenant #{tenant_id} exceeded ingest events/sec quota (#{st.effective_events_rate}/s)",
                retry_after_seconds: retry_after,
                limit: st.effective_events_rate,
                current: events,
              )
            end
          end
        end
      end

      # Registers `series_id` under `tenant_id` and enforces `max_active_series`.
      # Already-tracked series always succeed.
      def check_series!(tenant_id : String, series_id : UInt64) : Nil
        @mutex.synchronize do
          st = state_for_unlocked(tenant_id)
          cap = st.config.max_active_series
          return if cap <= 0_i64
          return if st.active_series.includes?(series_id)

          if st.active_series.size.to_i64 >= cap
            raise QuotaExceededError.new(
              tenant_id: tenant_id,
              resource: "active_series",
              message: "Tenant #{tenant_id} exceeded active series cardinality cap (#{cap})",
              retry_after_seconds: 60,
              limit: cap,
              current: st.active_series.size.to_i64,
            )
          end
          st.active_series.add(series_id)
        end
      end

      def active_series_count(tenant_id : String) : Int64
        @mutex.synchronize do
          @states[tenant_id]?.try(&.active_series.size.to_i64) || 0_i64
        end
      end

      # Acquires a concurrent query slot for `tenant_id`. Caller must call `permit.release`.
      def acquire_query_slot!(tenant_id : String) : QueryPermit
        @mutex.synchronize do
          st = state_for_unlocked(tenant_id)
          cap = QuotaEnforcer.scale_limit(st.config.max_concurrent_queries, @cluster_node_count.get)
          if cap > 0 && st.active_queries >= cap
            raise QuotaExceededError.new(
              tenant_id: tenant_id,
              resource: "query_concurrency",
              message: "Tenant #{tenant_id} exceeded max concurrent queries (#{cap})",
              retry_after_seconds: 1,
              limit: cap.to_i64,
              current: st.active_queries.to_i64,
            )
          end
          st.active_queries += 1
        end
        QueryPermit.new(self, tenant_id)
      end

      # Executes the block while holding a query concurrency permit, always
      # releasing the slot on return or exception.
      def with_query_slot(tenant_id : String, &)
        permit = acquire_query_slot!(tenant_id)
        begin
          yield
        ensure
          permit.release
        end
      end

      protected def release_query_slot(tenant_id : String) : Nil
        @mutex.synchronize do
          if st = @states[tenant_id]?
            st.active_queries -= 1 if st.active_queries > 0
          end
        end
      end

      def active_queries(tenant_id : String) : Int32
        @mutex.synchronize do
          @states[tenant_id]?.try(&.active_queries) || 0
        end
      end

      def check_query_memory!(tenant_id : String, bytes : Int64) : Nil
        cfg = quota_for(tenant_id)
        cap = cfg.max_query_memory_bytes
        return if cap <= 0_i64 || bytes <= cap

        raise QuotaExceededError.new(
          tenant_id: tenant_id,
          resource: "query_memory",
          message: "Tenant #{tenant_id} exceeded query memory budget (#{bytes} > #{cap} bytes)",
          retry_after_seconds: 5,
          limit: cap,
          current: bytes,
        )
      end

      def check_query_scan_bytes!(tenant_id : String, bytes : Int64) : Nil
        cfg = quota_for(tenant_id)
        cap = cfg.max_query_scan_bytes
        return if cap <= 0_i64 || bytes <= cap

        raise QuotaExceededError.new(
          tenant_id: tenant_id,
          resource: "query_scan_bytes",
          message: "Tenant #{tenant_id} exceeded query scan-byte budget (#{bytes} > #{cap} bytes)",
          retry_after_seconds: 5,
          limit: cap,
          current: bytes,
        )
      end

      def enforce_query_budgets!(
        tenant_id : String,
        memory_bytes : Int64 = 0_i64,
        scan_bytes : Int64 = 0_i64,
      ) : Nil
        check_query_memory!(tenant_id, memory_bytes)
        check_query_scan_bytes!(tenant_id, scan_bytes)
      end

      def reset_tenant(tenant_id : String) : Nil
        @mutex.synchronize { @states.delete(tenant_id) }
      end

      private def state_for_unlocked(tenant_id : String) : TenantState
        @states[tenant_id] ||= TenantState.new(@tenant_configs[tenant_id]? || @default_config, @cluster_node_count.get)
      end
    end
  end
end
