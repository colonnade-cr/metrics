require "atomic"
require "base64"
require "crypto/subtle"
require "digest/sha256"
require "http/headers"
require "json"
require "openssl/hmac"
require "sync"
require "queryflow-engine"
require "./fast_sha256"
require "./tenant_context"
require "./jwks"

module QueryFlow
  # Multi-tenant API key and JWT authentication and RBAC authorization.
  module Security
    # Raised when caller credentials are missing, malformed, expired, or invalid (HTTP 401).
    class AuthenticationError < QueryFlow::Error
    end

    # Raised when an authenticated principal lacks required roles/scopes or attempts
    # unauthorized cross-tenant access (HTTP 403).
    class AuthorizationError < QueryFlow::Error
    end

    # Scoped static API key binding credentials to a tenant, project, roles, and scopes.
    struct ApiKeyEntry
      # Raw API key secret string.
      getter key : String
      # Default tenant identifier bound to this key.
      getter tenant_id : String
      # Project identifier bound to this key.
      getter project_id : String
      # Principal identifier (defaults to `"apikey:<tenant_id>"` when empty).
      getter principal : String
      # RBAC roles granted to callers using this key.
      getter roles : Set(Role)
      # Fine-grained scopes granted to callers using this key.
      getter scopes : Set(String)
      # Whether callers using this key may override the tenant via request headers.
      getter? trusted_tenant_header : Bool

      # Creates an `ApiKeyEntry`. Raises `ArgumentError` if `key` or `tenant_id` is empty.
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

      # Materializes an authenticated `TenantContext` for this key, optionally scoped
      # to `tenant_override`.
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
      # Unique key identifier (for example, `"key_..."`).
      getter key_id : String
      # Lowercase SHA-256 hex digest of the raw API key secret.
      getter key_hash : String
      # Default tenant identifier bound to this key.
      getter tenant_id : String
      # Project identifier bound to this key.
      getter project_id : String
      # Principal identifier (defaults to `"apikey:<key_id>"` when empty).
      getter principal : String
      # RBAC roles granted to callers using this key.
      getter roles : Set(Role)
      # Fine-grained scopes granted to callers using this key.
      getter scopes : Set(String)
      # Whether callers using this key may override the tenant via request headers.
      getter? trusted_tenant_header : Bool
      # Optional UTC expiration timestamp after which the key is rejected.
      getter expires_at : Time?

      # Creates a `HashedApiKeyEntry`. Raises `ArgumentError` if `key_id`, `key_hash`,
      # or `tenant_id` is blank.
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

      # Returns `true` if `#expires_at` is set and `now >= expires_at`.
      def expired?(now : Time = Time.utc) : Bool
        if exp = @expires_at
          now >= exp
        else
          false
        end
      end

      # Materializes an authenticated `TenantContext` for this hashed key, optionally
      # scoped to `tenant_override`.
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
      # Shared HMAC-SHA256 secret for `HS256` tokens (may be empty if using `jwks_provider`).
      getter secret : String
      # Optional `JwksProvider` for asymmetric `RS256` / `ES256` verification.
      getter jwks_provider : JwksProvider?
      # Expected `iss` claim value, if issuer validation is enabled.
      getter issuer : String?
      # Expected `aud` claim value, if audience validation is enabled.
      getter audience : String?
      # Clock-skew leeway in seconds applied when checking `exp` and `nbf`.
      getter leeway_seconds : Int64
      # Claim name containing the tenant identifier (defaults to `"tenant_id"`).
      getter tenant_claim : String
      # Claim name containing the project identifier (defaults to `"project_id"`).
      getter project_claim : String
      # Claim name containing RBAC roles (defaults to `"roles"`).
      getter roles_claim : String
      # Claim name containing scopes (defaults to `"scopes"`, with `"scope"` fallback).
      getter scopes_claim : String

      # Creates a `JwtConfig`. Raises `ArgumentError` if both `secret` is empty and
      # `jwks_provider` is `nil`.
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
    #
    # ```
    # auth = QueryFlow::Security::AuthProvider.new
    # auth.add_api_key("secret-123", tenant_id: "acme", roles: [QueryFlow::Security::Role::Query])
    # auth.configure_jwt(secret: "jwt-signing-secret", issuer: "queryflow")
    #
    # headers = HTTP::Headers{"Authorization" => "ApiKey secret-123"}
    # ctx = auth.authenticate_http(headers, required_role: QueryFlow::Security::Role::Query)
    # ctx.tenant_id # => "acme"
    # ```
    class AuthProvider
      # Immutable box holding `JwtConfig` plus precomputed HMAC-SHA256 ipad/opad
      # midstates for lock-free, zero-allocation HS256 JWT verification.
      private class JwtConfigBox
        # Underlying `JwtConfig` settings.
        getter config : JwtConfig
        # Whether a non-empty HMAC-SHA256 shared secret is configured.
        getter? has_secret : Bool
        # Precomputed HMAC-SHA256 inner pad (`key ^ 0x36`) midstate.
        getter inner_ctx : LibCrypto::MetricsSHA256Ctx
        # Precomputed HMAC-SHA256 outer pad (`key ^ 0x5c`) midstate.
        getter outer_ctx : LibCrypto::MetricsSHA256Ctx

        # Precomputes HMAC-SHA256 ipad/opad SHA-256 midstates for `config.secret`.
        def initialize(@config : JwtConfig)
          secret = @config.secret
          @has_secret = !secret.empty?
          inner = uninitialized LibCrypto::MetricsSHA256Ctx
          outer = uninitialized LibCrypto::MetricsSHA256Ctx
          if @has_secret
            key_block = StaticArray(UInt8, 64).new(0_u8)
            if secret.bytesize > 64
              LibCrypto.metrics_sha256(secret.to_unsafe, secret.bytesize, key_block.to_unsafe)
            else
              key_block.to_unsafe.copy_from(secret.to_unsafe, secret.bytesize)
            end
            ipad = uninitialized UInt8[64]
            opad = uninitialized UInt8[64]
            64.times do |i|
              b = key_block.to_unsafe[i]
              ipad.to_unsafe[i] = b ^ 0x36_u8
              opad.to_unsafe[i] = b ^ 0x5c_u8
            end
            LibCrypto.metrics_sha256_init(pointerof(inner))
            LibCrypto.metrics_sha256_update(pointerof(inner), ipad.to_unsafe, 64)
            LibCrypto.metrics_sha256_init(pointerof(outer))
            LibCrypto.metrics_sha256_update(pointerof(outer), opad.to_unsafe, 64)
          end
          @inner_ctx = inner
          @outer_ctx = outer
        end
      end

      # Base64 / Base64URL decode lookup table (0..63 valid, 0xFF invalid).
      private B64_DECODE_TABLE = begin
        tbl = StaticArray(UInt8, 256).new(0xff_u8)
        26.times { |i| tbl['A'.ord + i] = i.to_u8 }
        26.times { |i| tbl['a'.ord + i] = (26 + i).to_u8 }
        10.times { |i| tbl['0'.ord + i] = (52 + i).to_u8 }
        tbl['+'.ord] = 62_u8
        tbl['-'.ord] = 62_u8
        tbl['/'.ord] = 63_u8
        tbl['_'.ord] = 63_u8
        tbl
      end

      @mutex = Sync::RWLock.new
      @api_keys = [] of ApiKeyEntry
      @hashed_api_keys = [] of HashedApiKeyEntry
      @managed_api_keys = [] of HashedApiKeyEntry
      @jwt_config : JwtConfig? = nil
      @jwt_config_box : Atomic(JwtConfigBox?)

      # Creates an `AuthProvider` with an optional initial `JwtConfig`.
      def initialize(@jwt_config : JwtConfig? = nil)
        initial_box = @jwt_config.try { |c| JwtConfigBox.new(c) }
        @jwt_config_box = Atomic(JwtConfigBox?).new(initial_box)
      end

      # Returns the lowercase SHA-256 hex digest of `raw_key`.
      def self.hash_api_key(raw_key : String) : String
        Digest::SHA256.hexdigest(raw_key)
      end

      # Registers (or replaces) a static plaintext API key scoped to `tenant_id` and `roles`.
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

        @mutex.write do
          @api_keys.reject! { |e| e.key.bytesize == key.bytesize && Crypto::Subtle.constant_time_compare(e.key.to_slice, key.to_slice) }
          @api_keys << entry
        end
      end

      # Removes a static plaintext API key using constant-time matching.
      # Returns `true` if a matching key was removed.
      def remove_api_key(key : String) : Bool
        @mutex.write do
          before = @api_keys.size
          @api_keys.reject! { |e| e.key.bytesize == key.bytesize && Crypto::Subtle.constant_time_compare(e.key.to_slice, key.to_slice) }
          @api_keys.size < before
        end
      end

      # Registers (or replaces by `key_id`) a static SHA-256 hashed API key entry.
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

        @mutex.write do
          @hashed_api_keys.reject! { |e| e.key_id == key_id }
          @hashed_api_keys << entry
        end
      end

      # Removes a static hashed API key by `key_id`. Returns `true` if removed.
      def remove_hashed_api_key(key_id : String) : Bool
        @mutex.write do
          before = @hashed_api_keys.size
          @hashed_api_keys.reject! { |e| e.key_id == key_id }
          @hashed_api_keys.size < before
        end
      end

      # Atomically replaces the control-plane-managed hashed API key set without
      # disturbing statically configured keys.
      def replace_managed_api_keys(entries : Enumerable(HashedApiKeyEntry)) : Nil
        copy = entries.to_a
        @mutex.write do
          @managed_api_keys = copy
        end
      end

      # Configures (or atomically replaces) JWT verification settings (`HS256` secret
      # and/or `RS256`/`ES256` `JwksProvider`, issuer, audience, leeway, and claim names).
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
        box = JwtConfigBox.new(cfg)
        @mutex.write do
          @jwt_config = cfg
          @jwt_config_box.set(box, :release)
        end
      end

      # Returns the active `JwtConfig`, or `nil` if JWT authentication is not configured.
      def jwt_config : JwtConfig?
        @jwt_config_box.get(:acquire).try(&.config)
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

        plain_keys, hashed_keys = @mutex.read do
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
      #
      # ```
      # auth = QueryFlow::Security::AuthProvider.new
      # auth.configure_jwt(secret: "my-secret", issuer: "queryflow")
      # token = QueryFlow::Security::AuthProvider.sign_jwt(
      #   {"iss" => JSON::Any.new("queryflow"), "tenant_id" => JSON::Any.new("acme")},
      #   "my-secret",
      # )
      # ctx = auth.authenticate_jwt(token)
      # ctx.tenant_id # => "acme"
      # ```
      def authenticate_jwt(
        token : String,
        requested_tenant : String? = nil,
        now : Time = Time.utc,
      ) : TenantContext
        box = @jwt_config_box.get(:acquire)
        raise AuthenticationError.new("JWT authentication is not configured") unless box
        cfg = box.config

        # Zero-allocation 3-part split: header.payload.signature
        tok_ptr = token.to_unsafe
        tok_len = token.bytesize
        dot1 = -1
        dot2 = -1
        i = 0
        while i < tok_len
          if tok_ptr[i] == '.'.ord.to_u8
            if dot1 < 0
              dot1 = i
            elsif dot2 < 0
              dot2 = i
            else
              raise AuthenticationError.new("Malformed JWT")
            end
          end
          i += 1
        end
        raise AuthenticationError.new("Malformed JWT") if dot1 < 0 || dot2 < 0

        header_b64_len = dot1
        payload_b64_start = dot1 + 1
        payload_b64_len = dot2 - payload_b64_start
        sig_b64_start = dot2 + 1
        sig_b64_len = tok_len - sig_b64_start

        # Decode header into stack buffer (heap fallback for oversized headers)
        hdr_stack = uninitialized UInt8[256]
        hdr_max = decoded_b64_max_size(header_b64_len)
        header_slice = if hdr_max <= 256
                         hdr_len = decode_base64url_into(tok_ptr, header_b64_len, hdr_stack.to_unsafe)
                         Slice.new(hdr_stack.to_unsafe, hdr_len)
                       else
                         buf = Bytes.new(hdr_max)
                         hdr_len = decode_base64url_into(tok_ptr, header_b64_len, buf.to_unsafe)
                         buf[0, hdr_len]
                       end

        # Decode signature into stack buffer (HS256 is 32 bytes; ES256 is 64 bytes; RS256 is 256-512 bytes)
        sig_stack = uninitialized UInt8[512]
        sig_max = decoded_b64_max_size(sig_b64_len)
        sig_slice = if sig_max <= 512
                      sig_len = decode_base64url_into(tok_ptr + sig_b64_start, sig_b64_len, sig_stack.to_unsafe)
                      Slice.new(sig_stack.to_unsafe, sig_len)
                    else
                      buf = Bytes.new(sig_max)
                      sig_len = decode_base64url_into(tok_ptr + sig_b64_start, sig_b64_len, buf.to_unsafe)
                      buf[0, sig_len]
                    end

        # Decode payload into stack buffer (heap fallback for large JWT payloads > 4 KiB)
        pay_stack = uninitialized UInt8[4096]
        pay_max = decoded_b64_max_size(payload_b64_len)
        payload_slice = if pay_max <= 4096
                          pay_len = decode_base64url_into(tok_ptr + payload_b64_start, payload_b64_len, pay_stack.to_unsafe)
                          Slice.new(pay_stack.to_unsafe, pay_len)
                        else
                          buf = Bytes.new(pay_max)
                          pay_len = decode_base64url_into(tok_ptr + payload_b64_start, payload_b64_len, buf.to_unsafe)
                          buf[0, pay_len]
                        end

        # Extract `alg` and optional `kid` from header (fast zero-alloc path with JSON.parse fallback)
        alg_kind, alg_str, kid = parse_jwt_header(header_slice)

        case alg_kind
        when 1 # HS256
          unless box.has_secret?
            raise AuthenticationError.new("Unsupported JWT algorithm: HS256 (shared secret not configured)")
          end
          unless sig_slice.size == 32
            raise AuthenticationError.new("Invalid JWT signature")
          end

          inner_ctx = box.inner_ctx
          LibCrypto.metrics_sha256_update(pointerof(inner_ctx), tok_ptr, dot2)
          inner_hash = uninitialized UInt8[32]
          LibCrypto.metrics_sha256_final(inner_hash.to_unsafe, pointerof(inner_ctx))

          outer_ctx = box.outer_ctx
          LibCrypto.metrics_sha256_update(pointerof(outer_ctx), inner_hash.to_unsafe, 32)
          expected_sig = uninitialized UInt8[32]
          LibCrypto.metrics_sha256_final(expected_sig.to_unsafe, pointerof(outer_ctx))

          # Constant-time 32-byte signature check
          diff = 0_u8
          s_ptr = sig_slice.to_unsafe
          e_ptr = expected_sig.to_unsafe
          k = 0
          while k < 32
            diff |= s_ptr[k] ^ e_ptr[k]
            k += 1
          end
          unless diff == 0_u8
            raise AuthenticationError.new("Invalid JWT signature")
          end
        when 2, 3 # RS256, ES256
          alg = alg_kind == 2 ? "RS256" : "ES256"
          jwks = cfg.jwks_provider
          unless jwks
            raise AuthenticationError.new("Unsupported JWT algorithm: #{alg} (JWKS provider not configured)")
          end
          signing_input = token.byte_slice(0, dot2)
          unless jwks.verify(alg, signing_input, sig_slice, kid: kid, now: now)
            raise AuthenticationError.new("Invalid JWT signature")
          end
        else
          raise AuthenticationError.new("Unsupported JWT algorithm: #{alg_str.inspect}")
        end

        # Fast streaming claims extraction & validation (falls back to JSON.parse for \uXXXX escapes)
        if ctx = parse_and_validate_claims_fast(payload_slice, cfg, requested_tenant, now.to_unix)
          return ctx
        end

        parse_and_validate_claims_fallback(payload_slice, cfg, requested_tenant, now.to_unix)
      end

      # Computes the maximum decoded byte length for a Base64URL string of `encoded_len` bytes.
      @[AlwaysInline]
      private def decoded_b64_max_size(encoded_len : Int32) : Int32
        ((encoded_len + 3) >> 2) * 3
      end

      # Fast zero-allocation Base64/Base64URL decoder supporting optional `=` padding.
      # Raises `AuthenticationError` on invalid length or characters.
      private def decode_base64url_into(src : Pointer(UInt8), len : Int32, dest : Pointer(UInt8)) : Int32
        # Strip trailing '=' padding if present (at most 2)
        while len > 0 && src[len - 1] == '='.ord.to_u8
          len -= 1
        end
        rem = len & 3
        raise AuthenticationError.new("Invalid Base64URL encoding in JWT") if rem == 1
        return 0 if len == 0

        tbl = B64_DECODE_TABLE.to_unsafe
        full_end = len - rem
        r = 0
        w = 0
        while r < full_end
          c0 = tbl[src[r]]
          c1 = tbl[src[r + 1]]
          c2 = tbl[src[r + 2]]
          c3 = tbl[src[r + 3]]
          if (c0 | c1 | c2 | c3) == 0xff_u8
            raise AuthenticationError.new("Invalid Base64URL encoding in JWT")
          end
          triple = (c0.to_u32 << 18) | (c1.to_u32 << 12) | (c2.to_u32 << 6) | c3.to_u32
          dest[w] = ((triple >> 16) & 0xff_u32).to_u8
          dest[w + 1] = ((triple >> 8) & 0xff_u32).to_u8
          dest[w + 2] = (triple & 0xff_u32).to_u8
          r += 4
          w += 3
        end

        if rem == 2
          c0 = tbl[src[r]]
          c1 = tbl[src[r + 1]]
          if (c0 | c1) == 0xff_u8
            raise AuthenticationError.new("Invalid Base64URL encoding in JWT")
          end
          dest[w] = ((c0.to_u32 << 2) | (c1.to_u32 >> 4)).to_u8
          w += 1
        elsif rem == 3
          c0 = tbl[src[r]]
          c1 = tbl[src[r + 1]]
          c2 = tbl[src[r + 2]]
          if (c0 | c1 | c2) == 0xff_u8
            raise AuthenticationError.new("Invalid Base64URL encoding in JWT")
          end
          dest[w] = ((c0.to_u32 << 2) | (c1.to_u32 >> 4)).to_u8
          dest[w + 1] = (((c1.to_u32 & 0x0f_u32) << 4) | (c2.to_u32 >> 2)).to_u8
          w += 2
        end

        w
      end

      # Advances `pos` past ASCII JSON whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`).
      @[AlwaysInline]
      private def skip_json_ws(ptr : Pointer(UInt8), pos : Int32, len : Int32) : Int32
        while pos < len
          b = ptr[pos]
          break unless b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
          pos += 1
        end
        pos
      end

      # Scans a plain JSON string token without escapes, returning {content_start, content_len, next_pos}.
      # Returns nil if a backslash escape or syntax error is encountered (caller falls back to JSON.parse).
      @[AlwaysInline]
      private def scan_plain_json_string(ptr : Pointer(UInt8), pos : Int32, len : Int32) : {Int32, Int32, Int32}?
        return nil unless pos < len && ptr[pos] == '"'.ord.to_u8
        pos += 1
        start = pos
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            return {start, pos - start, pos + 1}
          elsif b == '\\'.ord.to_u8 || b < 0x20_u8
            return nil
          end
          pos += 1
        end
        nil
      end

      # Skips any valid JSON value without allocating; returns nil on malformed input or backslash escapes.
      private def skip_json_value(ptr : Pointer(UInt8), pos : Int32, len : Int32) : Int32?
        pos = skip_json_ws(ptr, pos, len)
        return nil unless pos < len
        case ptr[pos]
        when '"'.ord.to_u8
          pos += 1
          while pos < len
            b = ptr[pos]
            if b == '"'.ord.to_u8
              return pos + 1
            elsif b == '\\'.ord.to_u8
              pos += 2
              return nil if pos > len
            elsif b < 0x20_u8
              return nil
            else
              pos += 1
            end
          end
          nil
        when '{'.ord.to_u8
          pos = skip_json_ws(ptr, pos + 1, len)
          return nil unless pos < len
          return pos + 1 if ptr[pos] == '}'.ord.to_u8
          loop do
            s = scan_plain_json_string(ptr, pos, len) || return nil
            pos = skip_json_ws(ptr, s[2], len)
            return nil unless pos < len && ptr[pos] == ':'.ord.to_u8
            pos = skip_json_value(ptr, pos + 1, len) || return nil
            pos = skip_json_ws(ptr, pos, len)
            return nil unless pos < len
            if ptr[pos] == ','.ord.to_u8
              pos = skip_json_ws(ptr, pos + 1, len)
            elsif ptr[pos] == '}'.ord.to_u8
              return pos + 1
            else
              return nil
            end
          end
        when '['.ord.to_u8
          pos = skip_json_ws(ptr, pos + 1, len)
          return nil unless pos < len
          return pos + 1 if ptr[pos] == ']'.ord.to_u8
          loop do
            pos = skip_json_value(ptr, pos, len) || return nil
            pos = skip_json_ws(ptr, pos, len)
            return nil unless pos < len
            if ptr[pos] == ','.ord.to_u8
              pos = skip_json_ws(ptr, pos + 1, len)
            elsif ptr[pos] == ']'.ord.to_u8
              return pos + 1
            else
              return nil
            end
          end
        when 't'.ord.to_u8
          return pos + 4 if pos + 4 <= len && Slice.new(ptr + pos, 4) == "true".to_slice
          nil
        when 'f'.ord.to_u8
          return pos + 5 if pos + 5 <= len && Slice.new(ptr + pos, 5) == "false".to_slice
          nil
        when 'n'.ord.to_u8
          return pos + 4 if pos + 4 <= len && Slice.new(ptr + pos, 4) == "null".to_slice
          nil
        else
          # Number
          start = pos
          pos += 1 if ptr[pos] == '-'.ord.to_u8
          return nil unless pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
          while pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
            pos += 1
          end
          if pos < len && ptr[pos] == '.'.ord.to_u8
            pos += 1
            return nil unless pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
            while pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
              pos += 1
            end
          end
          if pos < len && (ptr[pos] == 'e'.ord.to_u8 || ptr[pos] == 'E'.ord.to_u8)
            pos += 1
            pos += 1 if pos < len && (ptr[pos] == '+'.ord.to_u8 || ptr[pos] == '-'.ord.to_u8)
            return nil unless pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
            while pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
              pos += 1
            end
          end
          pos > start ? pos : nil
        end
      end

      # Returns `true` if `ptr[start, len]` equals the UTF-8 bytes of `expected`.
      @[AlwaysInline]
      private def slice_eq_str?(ptr : Pointer(UInt8), start : Int32, len : Int32, expected : String) : Bool
        len == expected.bytesize && Slice.new(ptr + start, len) == expected.to_slice
      end

      # Returns {alg_kind, alg_str, kid} where alg_kind: 1=HS256, 2=RS256, 3=ES256, 0=other/unsupported.
      private def parse_jwt_header(header_slice : Bytes) : {Int32, String?, String?}
        ptr = header_slice.to_unsafe
        len = header_slice.size
        pos = skip_json_ws(ptr, 0, len)
        if pos < len && ptr[pos] == '{'.ord.to_u8
          pos = skip_json_ws(ptr, pos + 1, len)
          alg_kind = 0
          alg_str : String? = nil
          kid : String? = nil
          ok = true

          if pos < len && ptr[pos] == '}'.ord.to_u8
            pos = skip_json_ws(ptr, pos + 1, len)
            ok = (pos == len)
          elsif pos < len && ptr[pos] == '"'.ord.to_u8
            loop do
              key = scan_plain_json_string(ptr, pos, len)
              unless key
                ok = false
                break
              end
              k_start, k_len, pos = key
              pos = skip_json_ws(ptr, pos, len)
              unless pos < len && ptr[pos] == ':'.ord.to_u8
                ok = false
                break
              end
              pos = skip_json_ws(ptr, pos + 1, len)

              if slice_eq_str?(ptr, k_start, k_len, "alg")
                val = scan_plain_json_string(ptr, pos, len)
                unless val
                  ok = false
                  break
                end
                v_start, v_len, pos = val
                if slice_eq_str?(ptr, v_start, v_len, "HS256")
                  alg_kind = 1
                  alg_str = "HS256"
                elsif slice_eq_str?(ptr, v_start, v_len, "RS256")
                  alg_kind = 2
                  alg_str = "RS256"
                elsif slice_eq_str?(ptr, v_start, v_len, "ES256")
                  alg_kind = 3
                  alg_str = "ES256"
                else
                  alg_kind = 0
                  alg_str = String.new(Slice.new(ptr + v_start, v_len))
                end
              elsif slice_eq_str?(ptr, k_start, k_len, "kid")
                val = scan_plain_json_string(ptr, pos, len)
                unless val
                  ok = false
                  break
                end
                v_start, v_len, pos = val
                kid = String.new(Slice.new(ptr + v_start, v_len))
              else
                next_pos = skip_json_value(ptr, pos, len)
                unless next_pos
                  ok = false
                  break
                end
                pos = next_pos
              end

              pos = skip_json_ws(ptr, pos, len)
              unless pos < len
                ok = false
                break
              end
              if ptr[pos] == ','.ord.to_u8
                pos = skip_json_ws(ptr, pos + 1, len)
              elsif ptr[pos] == '}'.ord.to_u8
                pos = skip_json_ws(ptr, pos + 1, len)
                ok = (pos == len)
                break
              else
                ok = false
                break
              end
            end
          else
            ok = false
          end

          if ok
            if alg_str.nil? || alg_str.downcase == "none"
              return {0, alg_str, kid}
            end
            return {alg_kind, alg_str, kid}
          end
        end

        # Fallback to full JSON.parse for escaped headers or error paths
        header = begin
          JSON.parse(String.new(header_slice)).as_h?
        rescue JSON::ParseException
          nil
        end
        raise AuthenticationError.new("Invalid JWT header") unless header

        alg = header["alg"]?.try(&.as_s?)
        kid_val = header["kid"]?.try(&.as_s?)
        if alg.nil? || alg.downcase == "none"
          return {0, alg, kid_val}
        end
        kind = case alg
               when "HS256" then 1
               when "RS256" then 2
               when "ES256" then 3
               else              0
               end
        {kind, alg, kid_val}
      end

      # Parses an unquoted integer JSON claim at `pos`, returning `{value, next_pos}`
      # or `nil` for floats, scientific notation, or invalid numbers.
      @[AlwaysInline]
      private def parse_json_int64_claim(ptr : Pointer(UInt8), pos : Int32, len : Int32) : {Int64, Int32}?
        return nil unless pos < len
        neg = false
        if ptr[pos] == '-'.ord.to_u8
          neg = true
          pos += 1
          return nil unless pos < len
        end
        d = ptr[pos]
        return nil unless d >= '0'.ord.to_u8 && d <= '9'.ord.to_u8
        if d == '0'.ord.to_u8 && pos + 1 < len && ptr[pos + 1] >= '0'.ord.to_u8 && ptr[pos + 1] <= '9'.ord.to_u8
          return nil
        end
        val = 0_u64
        digits = 0
        while pos < len
          c = ptr[pos]
          break unless c >= '0'.ord.to_u8 && c <= '9'.ord.to_u8
          return nil if digits >= 18
          val = val * 10_u64 + (c - '0'.ord.to_u8).to_u64
          pos += 1
          digits += 1
        end
        # Float or scientific notation -> fallback to full parser
        if pos < len && (ptr[pos] == '.'.ord.to_u8 || ptr[pos] == 'e'.ord.to_u8 || ptr[pos] == 'E'.ord.to_u8)
          return nil
        end
        {neg ? -val.to_i64 : val.to_i64, pos}
      end

      # Allocates a `String` from `ptr[start, len]`, setting its char-size fast path for ASCII.
      @[AlwaysInline]
      private def slice_to_string_fast(ptr : Pointer(UInt8), start : Int32, len : Int32) : String
        non_ascii = false
        i = 0
        while i < len
          if ptr[start + i] >= 0x80_u8
            non_ascii = true
            break
          end
          i += 1
        end
        String.new(len) do |buf|
          buf.copy_from(ptr + start, len) if len > 0
          {len, non_ascii ? 0 : len}
        end
      end

      # Trims leading and trailing ASCII whitespace from `ptr[start, len]` and returns a `String`.
      @[AlwaysInline]
      private def slice_to_stripped_string_fast(ptr : Pointer(UInt8), start : Int32, len : Int32) : String
        s = start
        e = start + len
        while s < e
          b = ptr[s]
          break unless b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
          s += 1
        end
        while e > s
          b = ptr[e - 1]
          break unless b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
          e -= 1
        end
        slice_to_string_fast(ptr, s, e - s)
      end

      # Case-insensitive ASCII role match directly on a byte slice (zero String allocations).
      @[AlwaysInline]
      private def parse_role_slice(ptr : Pointer(UInt8), start : Int32, len : Int32) : Role?
        s = start
        e = start + len
        while s < e && (ptr[s] == ' '.ord.to_u8 || ptr[s] == '\t'.ord.to_u8 || ptr[s] == '\n'.ord.to_u8 || ptr[s] == '\r'.ord.to_u8)
          s += 1
        end
        while e > s && (ptr[e - 1] == ' '.ord.to_u8 || ptr[e - 1] == '\t'.ord.to_u8 || ptr[e - 1] == '\n'.ord.to_u8 || ptr[e - 1] == '\r'.ord.to_u8)
          e -= 1
        end
        n = e - s
        case n
        when 4
          if eq_ascii_ci?(ptr, s, "read")
            Role::Query
          else
            nil
          end
        when 5
          if eq_ascii_ci?(ptr, s, "query")
            Role::Query
          elsif eq_ascii_ci?(ptr, s, "write")
            Role::Ingest
          elsif eq_ascii_ci?(ptr, s, "admin") || eq_ascii_ci?(ptr, s, "owner")
            Role::Admin
          else
            nil
          end
        when 6
          if eq_ascii_ci?(ptr, s, "ingest") || eq_ascii_ci?(ptr, s, "writer")
            Role::Ingest
          elsif eq_ascii_ci?(ptr, s, "reader")
            Role::Query
          else
            nil
          end
        when 9
          eq_ascii_ci?(ptr, s, "superuser") ? Role::Admin : nil
        else
          nil
        end
      end

      # Performs a case-insensitive ASCII equality check against lowercase `lower`.
      @[AlwaysInline]
      private def eq_ascii_ci?(ptr : Pointer(UInt8), start : Int32, lower : String) : Bool
        lptr = lower.to_unsafe
        i = 0
        n = lower.bytesize
        while i < n
          b = ptr[start + i]
          b = b + 32_u8 if b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8
          return false unless b == lptr[i]
          i += 1
        end
        true
      end

      # Fast streaming JWT claims parser & validator over decoded UTF-8 JSON bytes.
      # Returns nil ONLY when encountering an escape sequence or non-standard JSON type
      # that should be handled by `parse_and_validate_claims_fallback`.
      # Raises `AuthenticationError` / `AuthorizationError` directly for claim validation failures.
      private def parse_and_validate_claims_fast(
        payload_slice : Bytes,
        cfg : JwtConfig,
        requested_tenant : String?,
        now_unix : Int64,
      ) : TenantContext?
        ptr = payload_slice.to_unsafe
        len = payload_slice.size
        pos = skip_json_ws(ptr, 0, len)
        return nil unless pos < len && ptr[pos] == '{'.ord.to_u8
        pos = skip_json_ws(ptr, pos + 1, len)
        return nil unless pos < len

        has_exp = false
        exp_val = 0_i64
        has_nbf = false
        nbf_val = 0_i64
        iss_matched = false
        aud_matched = false
        tenant_start = -1
        tenant_len = 0
        project_start = -1
        project_len = 0
        sub_start = -1
        sub_len = 0
        roles = Set(Role).new
        scopes = Set(String).new
        has_primary_scopes = false
        fallback_scope_start = -1
        fallback_scope_len = 0

        expected_iss = cfg.issuer
        expected_aud = cfg.audience
        tenant_claim = cfg.tenant_claim
        project_claim = cfg.project_claim
        roles_claim = cfg.roles_claim
        scopes_claim = cfg.scopes_claim

        if ptr[pos] == '}'.ord.to_u8
          pos = skip_json_ws(ptr, pos + 1, len)
          return nil unless pos == len
        else
          loop do
            key = scan_plain_json_string(ptr, pos, len) || return nil
            k_start, k_len, pos = key
            pos = skip_json_ws(ptr, pos, len)
            return nil unless pos < len && ptr[pos] == ':'.ord.to_u8
            pos = skip_json_ws(ptr, pos + 1, len)
            return nil unless pos < len

            if slice_eq_str?(ptr, k_start, k_len, "exp")
              parsed = parse_json_int64_claim(ptr, pos, len) || return nil
              exp_val, pos = parsed
              has_exp = true
            elsif slice_eq_str?(ptr, k_start, k_len, "nbf")
              parsed = parse_json_int64_claim(ptr, pos, len) || return nil
              nbf_val, pos = parsed
              has_nbf = true
            elsif slice_eq_str?(ptr, k_start, k_len, "iss")
              if expected_iss
                val = scan_plain_json_string(ptr, pos, len) || return nil
                v_start, v_len, pos = val
                iss_matched = slice_eq_str?(ptr, v_start, v_len, expected_iss)
              else
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, "aud")
              if expected_aud
                if ptr[pos] == '"'.ord.to_u8
                  val = scan_plain_json_string(ptr, pos, len) || return nil
                  v_start, v_len, pos = val
                  aud_matched = slice_eq_str?(ptr, v_start, v_len, expected_aud)
                elsif ptr[pos] == '['.ord.to_u8
                  pos = skip_json_ws(ptr, pos + 1, len)
                  return nil unless pos < len
                  aud_matched = false
                  if ptr[pos] == ']'.ord.to_u8
                    pos += 1
                  else
                    loop do
                      if ptr[pos] == '"'.ord.to_u8
                        elem = scan_plain_json_string(ptr, pos, len) || return nil
                        e_start, e_len, pos = elem
                        aud_matched = true if !aud_matched && slice_eq_str?(ptr, e_start, e_len, expected_aud)
                      else
                        pos = skip_json_value(ptr, pos, len) || return nil
                      end
                      pos = skip_json_ws(ptr, pos, len)
                      return nil unless pos < len
                      if ptr[pos] == ','.ord.to_u8
                        pos = skip_json_ws(ptr, pos + 1, len)
                      elsif ptr[pos] == ']'.ord.to_u8
                        pos += 1
                        break
                      else
                        return nil
                      end
                    end
                  end
                else
                  aud_matched = false
                  pos = skip_json_value(ptr, pos, len) || return nil
                end
              else
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, tenant_claim)
              if ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                tenant_start, tenant_len, pos = val
              else
                tenant_start = -1
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, project_claim)
              if ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                project_start, project_len, pos = val
              else
                project_start = -1
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, "sub")
              if ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                sub_start, sub_len, pos = val
              else
                sub_start = -1
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, roles_claim)
              roles.clear
              if ptr[pos] == '['.ord.to_u8
                pos = skip_json_ws(ptr, pos + 1, len)
                return nil unless pos < len
                if ptr[pos] == ']'.ord.to_u8
                  pos += 1
                else
                  loop do
                    if ptr[pos] == '"'.ord.to_u8
                      elem = scan_plain_json_string(ptr, pos, len) || return nil
                      e_start, e_len, pos = elem
                      if role = parse_role_slice(ptr, e_start, e_len)
                        roles.add(role)
                      end
                    else
                      pos = skip_json_value(ptr, pos, len) || return nil
                    end
                    pos = skip_json_ws(ptr, pos, len)
                    return nil unless pos < len
                    if ptr[pos] == ','.ord.to_u8
                      pos = skip_json_ws(ptr, pos + 1, len)
                    elsif ptr[pos] == ']'.ord.to_u8
                      pos += 1
                      break
                    else
                      return nil
                    end
                  end
                end
              elsif ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                v_start, v_len, pos = val
                p = v_start
                v_end = v_start + v_len
                while p < v_end
                  while p < v_end && (ptr[p] == ' '.ord.to_u8 || ptr[p] == ','.ord.to_u8 || ptr[p] == '\t'.ord.to_u8 || ptr[p] == '\n'.ord.to_u8 || ptr[p] == '\r'.ord.to_u8)
                    p += 1
                  end
                  w_start = p
                  while p < v_end && !(ptr[p] == ' '.ord.to_u8 || ptr[p] == ','.ord.to_u8 || ptr[p] == '\t'.ord.to_u8 || ptr[p] == '\n'.ord.to_u8 || ptr[p] == '\r'.ord.to_u8)
                    p += 1
                  end
                  if p > w_start
                    if role = parse_role_slice(ptr, w_start, p - w_start)
                      roles.add(role)
                    end
                  end
                end
              else
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif slice_eq_str?(ptr, k_start, k_len, scopes_claim)
              has_primary_scopes = true
              scopes.clear
              if ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                v_start, v_len, pos = val
                add_scopes_from_slice(scopes, ptr, v_start, v_len)
              elsif ptr[pos] == '['.ord.to_u8
                pos = parse_scopes_array_fast(scopes, ptr, pos, len) || return nil
              else
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            elsif scopes_claim != "scope" && slice_eq_str?(ptr, k_start, k_len, "scope")
              if ptr[pos] == '"'.ord.to_u8
                val = scan_plain_json_string(ptr, pos, len) || return nil
                fallback_scope_start, fallback_scope_len, pos = val
              elsif ptr[pos] == '['.ord.to_u8
                if !has_primary_scopes
                  scopes.clear
                  pos = parse_scopes_array_fast(scopes, ptr, pos, len) || return nil
                  fallback_scope_start = -2
                else
                  pos = skip_json_value(ptr, pos, len) || return nil
                end
              else
                pos = skip_json_value(ptr, pos, len) || return nil
              end
            else
              pos = skip_json_value(ptr, pos, len) || return nil
            end

            pos = skip_json_ws(ptr, pos, len)
            return nil unless pos < len
            if ptr[pos] == ','.ord.to_u8
              pos = skip_json_ws(ptr, pos + 1, len)
            elsif ptr[pos] == '}'.ord.to_u8
              pos = skip_json_ws(ptr, pos + 1, len)
              return nil unless pos == len
              break
            else
              return nil
            end
          end
        end

        if has_exp && now_unix > exp_val + cfg.leeway_seconds
          raise AuthenticationError.new("JWT token has expired")
        end
        if has_nbf && now_unix + cfg.leeway_seconds < nbf_val
          raise AuthenticationError.new("JWT token is not yet valid")
        end
        if expected_iss && !iss_matched
          raise AuthenticationError.new("Invalid JWT issuer")
        end
        if expected_aud && !aud_matched
          raise AuthenticationError.new("Invalid JWT audience")
        end

        if tenant_start < 0
          raise AuthenticationError.new("JWT missing #{tenant_claim} claim")
        end
        tenant_id = slice_to_stripped_string_fast(ptr, tenant_start, tenant_len)
        if tenant_id.empty?
          raise AuthenticationError.new("JWT missing #{tenant_claim} claim")
        end

        project_id = if project_start >= 0
                       p_str = slice_to_stripped_string_fast(ptr, project_start, project_len)
                       p_str.empty? ? "default" : p_str
                     else
                       "default"
                     end

        principal = if sub_start >= 0
                      slice_to_string_fast(ptr, sub_start, sub_len)
                    else
                      "jwt:#{tenant_id}"
                    end

        if !has_primary_scopes && fallback_scope_start >= 0
          add_scopes_from_slice(scopes, ptr, fallback_scope_start, fallback_scope_len)
        end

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

      # Splits a whitespace- or comma-delimited scope byte slice and inserts each token into `scopes`.
      private def add_scopes_from_slice(scopes : Set(String), ptr : Pointer(UInt8), start : Int32, len : Int32) : Nil
        p = start
        end_pos = start + len
        while p < end_pos
          while p < end_pos
            b = ptr[p]
            break unless b == ' '.ord.to_u8 || b == ','.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
            p += 1
          end
          w_start = p
          while p < end_pos
            b = ptr[p]
            break if b == ' '.ord.to_u8 || b == ','.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
            p += 1
          end
          if p > w_start
            scopes.add(slice_to_string_fast(ptr, w_start, p - w_start))
          end
        end
      end

      # Parses a JSON string array of scopes directly from `ptr` starting at `pos`,
      # returning the index after `]` or `nil` if fallback parsing is required.
      private def parse_scopes_array_fast(scopes : Set(String), ptr : Pointer(UInt8), pos : Int32, len : Int32) : Int32?
        pos = skip_json_ws(ptr, pos + 1, len)
        return nil unless pos < len
        return pos + 1 if ptr[pos] == ']'.ord.to_u8
        loop do
          if ptr[pos] == '"'.ord.to_u8
            elem = scan_plain_json_string(ptr, pos, len) || return nil
            e_start, e_len, pos = elem
            scopes.add(slice_to_string_fast(ptr, e_start, e_len)) if e_len > 0
          else
            pos = skip_json_value(ptr, pos, len) || return nil
          end
          pos = skip_json_ws(ptr, pos, len)
          return nil unless pos < len
          if ptr[pos] == ','.ord.to_u8
            pos = skip_json_ws(ptr, pos + 1, len)
          elsif ptr[pos] == ']'.ord.to_u8
            return pos + 1
          else
            return nil
          end
        end
      end

      # Full `JSON.parse` fallback for validating JWT claims when the streaming parser
      # encounters escaped strings or non-integer numeric timestamps.
      private def parse_and_validate_claims_fallback(
        payload_bytes : Bytes,
        cfg : JwtConfig,
        requested_tenant : String?,
        now_unix : Int64,
      ) : TenantContext
        claims = begin
          JSON.parse(String.new(payload_bytes)).as_h?
        rescue JSON::ParseException
          nil
        end
        raise AuthenticationError.new("Invalid JWT claims") unless claims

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

      # Dispatches `token` to JWT or API-key authentication based on credential format and headers.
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

      # Extracts and trims `X-Scope-OrgID` or `X-Tenant-Id` from `headers`, or returns `nil`.
      private def extract_tenant_header(headers : HTTP::Headers) : String?
        raw = headers["X-Scope-OrgID"]? || headers["X-Tenant-Id"]?
        return nil unless raw
        trimmed = raw.strip
        trimmed.empty? ? nil : trimmed
      end

      # Extracts `{credential, is_explicit_api_key}` from `Authorization` (`Bearer`, `ApiKey`, `Basic`)
      # or `X-API-Key` HTTP headers.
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

      # Validates and resolves an optional `requested_tenant` override against `base_tenant`,
      # raising `AuthorizationError` unless `allow_override` is `true`.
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

      # Decodes a Base64URL string into raw `Bytes`, raising `AuthenticationError` on invalid input.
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

      # Coerces a numeric or numeric-string JWT claim (`exp`/`nbf`) to `Int64`, or `nil`.
      private def parse_claim_int64(any : JSON::Any) : Int64?
        case raw = any.raw
        when Int64   then raw
        when Float64 then raw.to_i64
        when String  then raw.to_i64?
        else              nil
        end
      end

      # Parses a JWT roles claim (string array or whitespace/comma-delimited string) into a `Set(Role)`.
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

      # Parses a JWT scopes claim (string array or whitespace/comma-delimited string) into a `Set(String)`.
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
