require "base64"
require "crypto/subtle"
require "digest/sha256"
require "http/headers"
require "json"
require "openssl/hmac"
require "querious-engine"
require "./tenant_context"
require "./jwks"

module Querious
  module Security
    # Raised when caller credentials are missing, malformed, expired, or invalid (HTTP 401).
    class AuthenticationError < Querious::Error
    end

    # Raised when an authenticated principal lacks required roles/scopes or attempts
    # unauthorized cross-tenant access (HTTP 403).
    class AuthorizationError < Querious::Error
    end

    # Scoped static API key binding credentials to a tenant, project, roles, and scopes.
    struct ApiKeyEntry
      getter key : String
      getter tenant_id : String
      getter project_id : String
      getter principal : String
      getter roles : Set(Role)
      getter scopes : Set(String)
      getter? trusted_tenant_header : Bool

      def initialize(
        @key : String,
        @tenant_id : String,
        @roles : Set(Role),
        @project_id : String = "default",
        @principal : String = "",
        @scopes : Set(String) = Set(String).new,
        @trusted_tenant_header : Bool = false,
      )
        raise ArgumentError.new("API key cannot be empty") if @key.empty?
        raise ArgumentError.new("tenant_id cannot be empty") if @tenant_id.strip.empty?
      end

      def to_context(tenant_override : String? = nil) : TenantContext
        TenantContext.new(
          tenant_id: tenant_override || @tenant_id,
          project_id: @project_id,
          principal: @principal.empty? ? "apikey:#{@tenant_id}" : @principal,
          roles: @roles.dup,
          scopes: @scopes.dup,
        )
      end
    end

    # Scoped hashed API key entry storing only the SHA-256 hex digest of the raw secret.
    struct HashedApiKeyEntry
      getter key_id : String
      getter key_hash : String
      getter tenant_id : String
      getter project_id : String
      getter principal : String
      getter roles : Set(Role)
      getter scopes : Set(String)
      getter? trusted_tenant_header : Bool
      getter expires_at : Time?

      def initialize(
        @key_id : String,
        @key_hash : String,
        @tenant_id : String,
        @roles : Set(Role),
        @project_id : String = "default",
        @principal : String = "",
        @scopes : Set(String) = Set(String).new,
        @trusted_tenant_header : Bool = false,
        @expires_at : Time? = nil,
      )
        raise ArgumentError.new("key_id cannot be empty") if @key_id.strip.empty?
        raise ArgumentError.new("key_hash cannot be empty") if @key_hash.strip.empty?
        raise ArgumentError.new("tenant_id cannot be empty") if @tenant_id.strip.empty?
        @key_hash = @key_hash.downcase
      end

      def expired?(now : Time = Time.utc) : Bool
        if exp = @expires_at
          now >= exp
        else
          false
        end
      end

      def to_context(tenant_override : String? = nil) : TenantContext
        TenantContext.new(
          tenant_id: tenant_override || @tenant_id,
          project_id: @project_id,
          principal: @principal.empty? ? "apikey:#{@key_id}" : @principal,
          roles: @roles.dup,
          scopes: @scopes.dup,
        )
      end
    end

    # Configuration for JWT validation (`HS256` via shared secret and/or
    # `RS256` / `ES256` via an OIDC/JWKS public-key provider).
    struct JwtConfig
      getter secret : String
      getter jwks_provider : JwksProvider?
      getter issuer : String?
      getter audience : String?
      getter leeway_seconds : Int64
      getter tenant_claim : String
      getter project_claim : String
      getter roles_claim : String
      getter scopes_claim : String

      def initialize(
        @secret : String = "",
        @issuer : String? = nil,
        @audience : String? = nil,
        @leeway_seconds : Int64 = 30_i64,
        @tenant_claim : String = "tenant_id",
        @project_claim : String = "project_id",
        @roles_claim : String = "roles",
        @scopes_claim : String = "scopes",
        @jwks_provider : JwksProvider? = nil,
      )
        if @secret.empty? && @jwks_provider.nil?
          raise ArgumentError.new("JWT requires either a non-empty secret or a jwks_provider")
        end
      end
    end

    # Multi-tenant authentication and RBAC provider supporting:
    # - Scoped static API keys and SHA-256 hashed / control-plane-managed API keys
    # - `HS256`, `RS256`, and `ES256` JWT verification (`exp`, `nbf`, `iss`, `aud`, `tenant_id`, `roles`)
    # - Strict `X-Scope-OrgID` / `X-Tenant-Id` header validation: NEVER trusts
    #   unauthenticated tenant headers; cross-tenant overrides are permitted ONLY
    #   for authenticated `Role::Admin` or explicitly trusted keys.
    class AuthProvider
      @mutex = Mutex.new
      @api_keys = [] of ApiKeyEntry
      @hashed_api_keys = [] of HashedApiKeyEntry
      @managed_api_keys = [] of HashedApiKeyEntry
      @jwt_config : JwtConfig? = nil

      def initialize(@jwt_config : JwtConfig? = nil)
      end

      def self.hash_api_key(raw_key : String) : String
        Digest::SHA256.hexdigest(raw_key)
      end

      def add_api_key(
        key : String,
        tenant_id : String,
        roles : Enumerable(Role),
        project_id : String = "default",
        principal : String = "",
        scopes : Enumerable(String) = [] of String,
        trusted_tenant_header : Bool = false,
      ) : Nil
        role_set = Set(Role).new
        roles.each { |r| role_set.add(r) }
        scope_set = Set(String).new
        scopes.each { |s| scope_set.add(s) }

        entry = ApiKeyEntry.new(
          key: key,
          tenant_id: tenant_id,
          roles: role_set,
          project_id: project_id,
          principal: principal,
          scopes: scope_set,
          trusted_tenant_header: trusted_tenant_header,
        )

        @mutex.synchronize do
          @api_keys.reject! { |e| e.key.bytesize == key.bytesize && Crypto::Subtle.constant_time_compare(e.key.to_slice, key.to_slice) }
          @api_keys << entry
        end
      end

      def remove_api_key(key : String) : Bool
        @mutex.synchronize do
          before = @api_keys.size
          @api_keys.reject! { |e| e.key.bytesize == key.bytesize && Crypto::Subtle.constant_time_compare(e.key.to_slice, key.to_slice) }
          @api_keys.size < before
        end
      end

      def add_hashed_api_key(
        key_id : String,
        key_hash : String,
        tenant_id : String,
        roles : Enumerable(Role),
        project_id : String = "default",
        principal : String = "",
        scopes : Enumerable(String) = [] of String,
        trusted_tenant_header : Bool = false,
        expires_at : Time? = nil,
      ) : Nil
        role_set = Set(Role).new
        roles.each { |r| role_set.add(r) }
        scope_set = Set(String).new
        scopes.each { |s| scope_set.add(s) }

        entry = HashedApiKeyEntry.new(
          key_id: key_id,
          key_hash: key_hash,
          tenant_id: tenant_id,
          roles: role_set,
          project_id: project_id,
          principal: principal,
          scopes: scope_set,
          trusted_tenant_header: trusted_tenant_header,
          expires_at: expires_at,
        )

        @mutex.synchronize do
          @hashed_api_keys.reject! { |e| e.key_id == key_id }
          @hashed_api_keys << entry
        end
      end

      def remove_hashed_api_key(key_id : String) : Bool
        @mutex.synchronize do
          before = @hashed_api_keys.size
          @hashed_api_keys.reject! { |e| e.key_id == key_id }
          @hashed_api_keys.size < before
        end
      end

      # Atomically replaces the control-plane-managed hashed API key set without
      # disturbing statically configured keys.
      def replace_managed_api_keys(entries : Enumerable(HashedApiKeyEntry)) : Nil
        copy = entries.to_a
        @mutex.synchronize do
          @managed_api_keys = copy
        end
      end

      def configure_jwt(
        secret : String = "",
        issuer : String? = nil,
        audience : String? = nil,
        leeway_seconds : Int64 = 30_i64,
        tenant_claim : String = "tenant_id",
        project_claim : String = "project_id",
        roles_claim : String = "roles",
        scopes_claim : String = "scopes",
        jwks_provider : JwksProvider? = nil,
      ) : Nil
        cfg = JwtConfig.new(
          secret: secret,
          issuer: issuer,
          audience: audience,
          leeway_seconds: leeway_seconds,
          tenant_claim: tenant_claim,
          project_claim: project_claim,
          roles_claim: roles_claim,
          scopes_claim: scopes_claim,
          jwks_provider: jwks_provider,
        )
        @mutex.synchronize { @jwt_config = cfg }
      end

      def jwt_config : JwtConfig?
        @mutex.synchronize { @jwt_config }
      end

      # Signs an HS256 JWT payload with `secret`. Useful for tests and token issuance.
      def self.sign_jwt(claims : Hash(String, JSON::Any), secret : String) : String
        header_json = %({"alg":"HS256","typ":"JWT"})
        payload_json = claims.to_json
        header_b64 = Base64.urlsafe_encode(header_json, padding: false)
        payload_b64 = Base64.urlsafe_encode(payload_json, padding: false)
        signing_input = "#{header_b64}.#{payload_b64}"
        sig = OpenSSL::HMAC.digest(:sha256, secret, signing_input)
        sig_b64 = Base64.urlsafe_encode(sig, padding: false)
        "#{signing_input}.#{sig_b64}"
      end

      # Authenticates a raw API key with constant-time comparison across all
      # static plaintext keys and SHA-256 hashed / control-plane-managed keys.
      # Raises `AuthorizationError` if `requested_tenant` differs from the key's
      # tenant and the key is neither `Role::Admin` nor `trusted_tenant_header`.
      def authenticate_api_key(
        key : String,
        requested_tenant : String? = nil,
        now : Time = Time.utc,
      ) : TenantContext?
        return nil if key.empty?
        key_bytes = key.to_slice
        key_hash_bytes = AuthProvider.hash_api_key(key).to_slice

        plain_keys, hashed_keys = @mutex.synchronize do
          {@api_keys.dup, @hashed_api_keys + @managed_api_keys}
        end

        matched_plain : ApiKeyEntry? = nil
        # Scan all entries to avoid leaking key position via timing.
        plain_keys.each do |entry|
          entry_bytes = entry.key.to_slice
          if entry_bytes.size == key_bytes.size && Crypto::Subtle.constant_time_compare(entry_bytes, key_bytes)
            matched_plain = entry
          end
        end

        matched_hashed : HashedApiKeyEntry? = nil
        hashed_keys.each do |entry|
          entry_hash_bytes = entry.key_hash.to_slice
          if entry_hash_bytes.size == key_hash_bytes.size &&
             Crypto::Subtle.constant_time_compare(entry_hash_bytes, key_hash_bytes)
            matched_hashed = entry
          end
        end

        if matched = matched_plain
          effective_tenant = resolve_tenant_override(
            base_tenant: matched.tenant_id,
            requested_tenant: requested_tenant,
            allow_override: matched.roles.includes?(Role::Admin) || matched.trusted_tenant_header?,
          )
          return matched.to_context(effective_tenant)
        end

        if matched = matched_hashed
          return nil if matched.expired?(now)
          effective_tenant = resolve_tenant_override(
            base_tenant: matched.tenant_id,
            requested_tenant: requested_tenant,
            allow_override: matched.roles.includes?(Role::Admin) || matched.trusted_tenant_header?,
          )
          return matched.to_context(effective_tenant)
        end

        nil
      end

      # Validates an `HS256`, `RS256`, or `ES256` JWT, checking signature,
      # `exp`, `nbf`, `iss`, `aud`, and extracting `tenant_id`, `project_id`,
      # `roles`, and `scopes`.
      def authenticate_jwt(
        token : String,
        requested_tenant : String? = nil,
        now : Time = Time.utc,
      ) : TenantContext
        cfg = @mutex.synchronize { @jwt_config }
        raise AuthenticationError.new("JWT authentication is not configured") unless cfg

        parts = token.split('.')
        raise AuthenticationError.new("Malformed JWT") unless parts.size == 3

        header_b64, payload_b64, sig_b64 = parts[0], parts[1], parts[2]
        header_bytes = decode_base64url(header_b64)
        payload_bytes = decode_base64url(payload_b64)
        provided_sig = decode_base64url(sig_b64)

        header = begin
          JSON.parse(String.new(header_bytes)).as_h?
        rescue JSON::ParseException
          nil
        end
        raise AuthenticationError.new("Invalid JWT header") unless header

        alg = header["alg"]?.try(&.as_s?)
        if alg.nil? || alg.downcase == "none"
          raise AuthenticationError.new("Unsupported JWT algorithm: #{alg.inspect}")
        end

        signing_input = "#{header_b64}.#{payload_b64}"

        case alg
        when "HS256"
          if cfg.secret.empty?
            raise AuthenticationError.new("Unsupported JWT algorithm: HS256 (shared secret not configured)")
          end
          expected_sig = OpenSSL::HMAC.digest(:sha256, cfg.secret, signing_input)
          unless provided_sig.size == expected_sig.size &&
                 Crypto::Subtle.constant_time_compare(provided_sig, expected_sig)
            raise AuthenticationError.new("Invalid JWT signature")
          end
        when "RS256", "ES256"
          jwks = cfg.jwks_provider
          unless jwks
            raise AuthenticationError.new("Unsupported JWT algorithm: #{alg} (JWKS provider not configured)")
          end
          kid = header["kid"]?.try(&.as_s?)
          unless jwks.verify(alg, signing_input, provided_sig, kid: kid, now: now)
            raise AuthenticationError.new("Invalid JWT signature")
          end
        else
          raise AuthenticationError.new("Unsupported JWT algorithm: #{alg.inspect}")
        end

        claims = begin
          JSON.parse(String.new(payload_bytes)).as_h?
        rescue JSON::ParseException
          nil
        end
        raise AuthenticationError.new("Invalid JWT claims") unless claims

        now_unix = now.to_unix
        if exp_any = claims["exp"]?
          exp = parse_claim_int64(exp_any) || raise AuthenticationError.new("Invalid JWT exp claim")
          if now_unix > exp + cfg.leeway_seconds
            raise AuthenticationError.new("JWT token has expired")
          end
        end

        if nbf_any = claims["nbf"]?
          nbf = parse_claim_int64(nbf_any) || raise AuthenticationError.new("Invalid JWT nbf claim")
          if now_unix + cfg.leeway_seconds < nbf
            raise AuthenticationError.new("JWT token is not yet valid")
          end
        end

        if expected_iss = cfg.issuer
          actual_iss = claims["iss"]?.try(&.as_s?)
          unless actual_iss == expected_iss
            raise AuthenticationError.new("Invalid JWT issuer")
          end
        end

        if expected_aud = cfg.audience
          aud_any = claims["aud"]?
          aud_ok = case raw = aud_any.try(&.raw)
                   when String
                     raw == expected_aud
                   when Array(JSON::Any)
                     raw.any? { |elem| elem.as_s? == expected_aud }
                   else
                     false
                   end
          unless aud_ok
            raise AuthenticationError.new("Invalid JWT audience")
          end
        end

        tenant_id = claims[cfg.tenant_claim]?.try(&.as_s?).try(&.strip)
        if tenant_id.nil? || tenant_id.empty?
          raise AuthenticationError.new("JWT missing #{cfg.tenant_claim} claim")
        end

        project_id = claims[cfg.project_claim]?.try(&.as_s?).try(&.strip)
        project_id = "default" if project_id.nil? || project_id.empty?
        principal = claims["sub"]?.try(&.as_s?) || "jwt:#{tenant_id}"

        roles = parse_roles_claim(claims[cfg.roles_claim]?)
        scopes = parse_scopes_claim(claims[cfg.scopes_claim]? || claims["scope"]?)

        effective_tenant = resolve_tenant_override(
          base_tenant: tenant_id,
          requested_tenant: requested_tenant,
          allow_override: roles.includes?(Role::Admin),
        )

        TenantContext.new(
          tenant_id: effective_tenant,
          project_id: project_id,
          principal: principal,
          roles: roles,
          scopes: scopes,
        )
      end

      # Authenticates an incoming HTTP request using:
      # - `Authorization: Bearer <jwt_or_api_key>`
      # - `Authorization: ApiKey <api_key>`
      # - `Authorization: Basic <base64(user:secret)>`
      # - `X-API-Key: <api_key>`
      #
      # Optional tenant override headers (`X-Scope-OrgID` or `X-Tenant-Id`) are
      # ONLY honored after authentication succeeds and the caller has `Role::Admin`
      # or a trusted key. Unauthenticated tenant headers are NEVER trusted.
      def authenticate_http(
        headers : HTTP::Headers,
        required_role : Role? = nil,
        now : Time = Time.utc,
      ) : TenantContext
        requested_tenant = extract_tenant_header(headers)
        token, is_explicit_api_key = extract_http_credential(headers)

        if token.nil? || token.empty?
          raise AuthenticationError.new("Missing authentication credentials")
        end

        ctx = authenticate_token(token, requested_tenant, is_explicit_api_key, now)

        if req_role = required_role
          unless ctx.has_role?(req_role)
            raise AuthorizationError.new("Insufficient permissions: requires #{req_role} role")
          end
        end

        ctx
      end

      # Authenticates a username/password pair (for PostgreSQL Wire Protocol v3 or Basic Auth).
      # Treats `password` as either an API key or a JWT. If `user` is non-empty and
      # differs from the token's tenant, treats `user` as a requested tenant override
      # only when the caller is `Role::Admin` or has a trusted key (otherwise binds
      # strictly to the credential's own tenant).
      def authenticate_password(
        user : String,
        password : String,
        required_role : Role? = nil,
        requested_tenant : String? = nil,
        now : Time = Time.utc,
      ) : TenantContext
        if password.empty?
          raise AuthenticationError.new("Missing password/token")
        end

        ctx = authenticate_token(password, requested_tenant, false, now)

        if req_role = required_role
          unless ctx.has_role?(req_role)
            raise AuthorizationError.new("Insufficient permissions: requires #{req_role} role")
          end
        end

        ctx
      end

      private def authenticate_token(
        token : String,
        requested_tenant : String?,
        is_explicit_api_key : Bool,
        now : Time,
      ) : TenantContext
        if !is_explicit_api_key && token.count('.') == 2 && jwt_config
          return authenticate_jwt(token, requested_tenant, now)
        end

        if ctx = authenticate_api_key(token, requested_tenant, now)
          return ctx
        end

        # Fall back to JWT if caller passed a JWT via X-API-Key or similar
        if token.count('.') == 2 && jwt_config
          return authenticate_jwt(token, requested_tenant, now)
        end

        raise AuthenticationError.new("Invalid authentication credentials")
      end

      private def extract_tenant_header(headers : HTTP::Headers) : String?
        raw = headers["X-Scope-OrgID"]? || headers["X-Tenant-Id"]?
        return nil unless raw
        trimmed = raw.strip
        trimmed.empty? ? nil : trimmed
      end

      private def extract_http_credential(headers : HTTP::Headers) : {String?, Bool}
        if auth = headers["Authorization"]?
          trimmed = auth.strip
          if trimmed.size > 7 && trimmed[0, 7].downcase == "bearer "
            return {trimmed[7..].strip, false}
          elsif trimmed.size > 7 && trimmed[0, 7].downcase == "apikey "
            return {trimmed[7..].strip, true}
          elsif trimmed.size > 6 && trimmed[0, 6].downcase == "basic "
            encoded = trimmed[6..].strip
            begin
              decoded = Base64.decode_string(encoded)
              if idx = decoded.index(':')
                pass = decoded[(idx + 1)..]
                user = decoded[0...idx]
                return {pass.empty? ? user : pass, false}
              end
            rescue Base64::Error
              raise AuthenticationError.new("Invalid Basic Authorization header")
            end
          end
        end

        if api_key = headers["X-API-Key"]?
          return {api_key.strip, true}
        end

        {nil, false}
      end

      private def resolve_tenant_override(
        base_tenant : String,
        requested_tenant : String?,
        allow_override : Bool,
      ) : String
        return base_tenant unless requested_tenant
        trimmed = requested_tenant.strip
        return base_tenant if trimmed.empty? || trimmed == base_tenant

        unless allow_override
          raise AuthorizationError.new("Tenant header override #{trimmed.inspect} is not allowed for tenant #{base_tenant.inspect}")
        end
        trimmed
      end

      private def decode_base64url(str : String) : Bytes
        padded = case str.bytesize % 4
                 when 2 then "#{str}=="
                 when 3 then "#{str}="
                 when 0 then str
                 else        raise AuthenticationError.new("Invalid Base64URL encoding in JWT")
                 end
        Base64.decode(padded)
      rescue Base64::Error
        raise AuthenticationError.new("Invalid Base64URL encoding in JWT")
      end

      private def parse_claim_int64(any : JSON::Any) : Int64?
        case raw = any.raw
        when Int64   then raw
        when Float64 then raw.to_i64
        when String  then raw.to_i64?
        else              nil
        end
      end

      private def parse_roles_claim(any : JSON::Any?) : Set(Role)
        roles = Set(Role).new
        return roles unless any

        case raw = any.raw
        when Array(JSON::Any)
          raw.each do |elem|
            if s = elem.as_s?
              if role = Role.parse?(s)
                roles.add(role)
              end
            end
          end
        when String
          raw.split(/[\s,]+/) do |part|
            next if part.empty?
            if role = Role.parse?(part)
              roles.add(role)
            end
          end
        end

        roles
      end

      private def parse_scopes_claim(any : JSON::Any?) : Set(String)
        scopes = Set(String).new
        return scopes unless any

        case raw = any.raw
        when Array(JSON::Any)
          raw.each do |elem|
            if s = elem.as_s?
              scopes.add(s) unless s.empty?
            end
          end
        when String
          raw.split(/[\s,]+/) do |part|
            scopes.add(part) unless part.empty?
          end
        end

        scopes
      end
    end
  end
end
