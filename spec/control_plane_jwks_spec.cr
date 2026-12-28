require "./spec_helper"
require "base64"
require "file_utils"
require "json"

private module TestKeyHelper
  def self.generate_rsa_keypair : {String, String, String, String}
    priv_pem = run_openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"])
    pub_pem = run_openssl(["pkey", "-pubout"], input: priv_pem)
    spki_der = pem_to_der(pub_pem)
    n_bytes, e_bytes = extract_rsa_n_e(spki_der)
    n_b64 = Base64.urlsafe_encode(n_bytes, padding: false)
    e_b64 = Base64.urlsafe_encode(e_bytes, padding: false)
    {priv_pem, pub_pem, n_b64, e_b64}
  end

  def self.generate_ec_p256_keypair : {String, String, String, String}
    priv_pem = run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
    pub_pem = run_openssl(["pkey", "-pubout"], input: priv_pem)
    spki_der = pem_to_der(pub_pem)
    # Uncompressed P-256 SPKI ends with 0x04 || x(32) || y(32)
    point = spki_der[(spki_der.size - 65)..]
    raise "Expected uncompressed EC point" unless point[0] == 0x04_u8
    x_b64 = Base64.urlsafe_encode(point[1, 32], padding: false)
    y_b64 = Base64.urlsafe_encode(point[33, 32], padding: false)
    {priv_pem, pub_pem, x_b64, y_b64}
  end

  private def self.run_openssl(args : Array(String), input : String? = nil) : String
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    stdin = input ? IO::Memory.new(input) : Process::Redirect::Close
    status = Process.run("openssl", args, input: stdin, output: stdout, error: stderr)
    unless status.success?
      raise "openssl #{args.join(' ')} failed: #{stderr}"
    end
    stdout.to_s
  end

  private def self.pem_to_der(pem : String) : Bytes
    b64 = pem.lines.reject { |l| l.starts_with?("-----") || l.strip.empty? }.join
    Base64.decode(b64)
  end

  private def self.read_tlv(data : Bytes, pos : Int32) : {UInt8, Bytes, Int32}
    tag = data[pos]
    pos += 1
    first = data[pos].to_i32
    pos += 1
    len = if (first & 0x80) == 0
            first
          else
            n = first & 0x7f
            val = 0
            n.times do
              val = (val << 8) | data[pos].to_i32
              pos += 1
            end
            val
          end
    {tag, data[pos, len], pos + len}
  end

  private def self.extract_rsa_n_e(spki_der : Bytes) : {Bytes, Bytes}
    _, seq, _ = read_tlv(spki_der, 0)
    _, _, pos = read_tlv(seq, 0)       # AlgorithmIdentifier
    _, bit_str, _ = read_tlv(seq, pos) # BIT STRING (first byte is unused bits 0x00)
    rsa_pub_der = bit_str[1..]
    _, rsa_seq, _ = read_tlv(rsa_pub_der, 0)
    _, n_raw, pos2 = read_tlv(rsa_seq, 0)
    _, e_raw, _ = read_tlv(rsa_seq, pos2)
    {strip_leading_zero(n_raw), strip_leading_zero(e_raw)}
  end

  private def self.strip_leading_zero(bytes : Bytes) : Bytes
    start = 0
    while start < bytes.size - 1 && bytes[start] == 0x00_u8
      start += 1
    end
    bytes[start..]
  end
end

describe "Group 3 & 4: Asymmetric JWT/JWKS, Control Plane, Audit Log, Structured Logger" do
  describe Colonnade::Security::Asn1Der do
    it "encodes unsigned integers with positive padding and round-trips P1363 <-> DER ECDSA signatures" do
      # High bit set gets leading 0x00
      msb_set = Bytes[0x80, 0x01]
      der_int = Colonnade::Security::Asn1Der.encode_unsigned_integer(msb_set)
      der_int.should eq(Bytes[0x02, 0x03, 0x00, 0x80, 0x01])

      # Redundant leading zeros are stripped
      extra_zeros = Bytes[0x00, 0x00, 0x7f, 0x02]
      Colonnade::Security::Asn1Der.encode_unsigned_integer(extra_zeros).should eq(Bytes[0x02, 0x02, 0x7f, 0x02])

      # P1363 <-> DER roundtrip with leading zeros in r and MSB set in s
      raw = Bytes.new(64, 0_u8)
      raw[2] = 0x12_u8
      raw[31] = 0xab_u8
      raw[32] = 0xff_u8
      raw[63] = 0x01_u8

      der_sig = Colonnade::Security::Asn1Der.p1363_to_der(raw).not_nil!
      roundtripped = Colonnade::Security::Asn1Der.der_to_p1363(der_sig)
      roundtripped.should eq(raw)

      # Invalid P1363 length returns nil
      Colonnade::Security::Asn1Der.p1363_to_der(Bytes[1, 2, 3]).should be_nil
    end
  end

  describe "Asymmetric JWT (RS256 & ES256) and OIDC/JWKS" do
    it "signs and verifies RS256 and ES256 JWTs via PEM and RFC 7517 JWKS JSON" do
      rsa_priv, rsa_pub, rsa_n, rsa_e = TestKeyHelper.generate_rsa_keypair
      ec_priv, ec_pub, ec_x, ec_y = TestKeyHelper.generate_ec_p256_keypair

      now = Time.utc(2026, 6, 1, 12, 0, 0)
      claims = {
        "sub"        => JSON::Any.new("svc-oidc"),
        "iss"        => JSON::Any.new("https://idp.colonnade.dev"),
        "aud"        => JSON::Any.new("colonnade-api"),
        "iat"        => JSON::Any.new(now.to_unix - 10),
        "exp"        => JSON::Any.new(now.to_unix + 600),
        "tenant_id"  => JSON::Any.new("acme-oidc"),
        "project_id" => JSON::Any.new("prod"),
        "roles"      => JSON::Any.new([JSON::Any.new("ingest"), JSON::Any.new("query")]),
        "scopes"     => JSON::Any.new("metrics:read"),
      }

      rs_jwt = Colonnade::Security::AsymmetricJwt.sign_rs256(claims, rsa_priv, kid: "rsa-k1")
      es_jwt = Colonnade::Security::AsymmetricJwt.sign_es256(claims, ec_priv, kid: "ec-k1")
      es_jwt_no_kid = Colonnade::Security::AsymmetricJwt.sign_es256(claims, ec_priv)

      # 1. Verify via static PEM keys
      pem_jwks = Colonnade::Security::JwksProvider.new
      pem_jwks.add_pem_public_key(rsa_pub, alg: "RS256", kid: "rsa-k1")
      pem_jwks.add_pem_public_key(ec_pub, alg: "ES256", kid: "ec-k1")

      pem_auth = Colonnade::Security::AuthProvider.new
      pem_auth.configure_jwt(
        issuer: "https://idp.colonnade.dev",
        audience: "colonnade-api",
        jwks_provider: pem_jwks,
      )

      rs_ctx = pem_auth.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{rs_jwt}"}, Colonnade::Security::Role::Ingest, now: now)
      rs_ctx.tenant_id.should eq("acme-oidc")
      rs_ctx.principal.should eq("svc-oidc")
      rs_ctx.can_query?.should be_true

      es_ctx = pem_auth.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{es_jwt}"}, Colonnade::Security::Role::Query, now: now)
      es_ctx.tenant_id.should eq("acme-oidc")
      es_ctx.has_scope?("metrics:read").should be_true

      # Omitted kid falls back to trying keys matching alg
      pem_auth.authenticate_jwt(es_jwt_no_kid, now: now).tenant_id.should eq("acme-oidc")

      # 2. Verify via RFC 7517 JWKS JSON (pure-Crystal SPKI DER builders)
      jwks_json = {
        "keys" => [
          {
            "kty" => "RSA",
            "use" => "sig",
            "alg" => "RS256",
            "kid" => "rsa-k1",
            "n"   => rsa_n,
            "e"   => rsa_e,
          },
          {
            "kty" => "EC",
            "crv" => "P-256",
            "use" => "sig",
            "alg" => "ES256",
            "kid" => "ec-k1",
            "x"   => ec_x,
            "y"   => ec_y,
          },
          {
            # Encryption key should be ignored
            "kty" => "RSA",
            "use" => "enc",
            "kid" => "enc-ignored",
            "n"   => rsa_n,
            "e"   => rsa_e,
          },
        ],
      }.to_json

      json_jwks = Colonnade::Security::JwksProvider.new
      loaded = json_jwks.load_jwks_json(jwks_json, now: now)
      loaded.size.should eq(2)

      json_auth = Colonnade::Security::AuthProvider.new
      json_auth.configure_jwt(
        issuer: "https://idp.colonnade.dev",
        audience: "colonnade-api",
        jwks_provider: json_jwks,
      )

      json_auth.authenticate_jwt(rs_jwt, now: now).tenant_id.should eq("acme-oidc")
      json_auth.authenticate_jwt(es_jwt, now: now).tenant_id.should eq("acme-oidc")

      # 3. Reject tampered signatures
      tampered_rs = rs_jwt[0...-6] + "AAAAAA"
      expect_raises(Colonnade::Security::AuthenticationError, /Invalid JWT signature/) do
        json_auth.authenticate_jwt(tampered_rs, now: now)
      end

      tampered_es = es_jwt[0...-6] + "BBBBBB"
      expect_raises(Colonnade::Security::AuthenticationError, /Invalid JWT signature/) do
        json_auth.authenticate_jwt(tampered_es, now: now)
      end

      # 4. Reject alg: "none"
      none_header = Base64.urlsafe_encode(%({"alg":"none","typ":"JWT"}), padding: false)
      payload_b64 = Base64.urlsafe_encode(claims.to_json, padding: false)
      none_jwt = "#{none_header}.#{payload_b64}."
      expect_raises(Colonnade::Security::AuthenticationError, /Unsupported JWT algorithm/) do
        json_auth.authenticate_jwt(none_jwt, now: now)
      end

      # 5. Reject HS256 token when only JWKS (no secret) is configured
      hs_jwt = Colonnade::Security::AuthProvider.sign_jwt(claims, "some-secret")
      expect_raises(Colonnade::Security::AuthenticationError, /Unsupported JWT algorithm/) do
        json_auth.authenticate_jwt(hs_jwt, now: now)
      end

      # 6. Reject RS256 token when only HS256 secret (no JWKS) is configured
      hs_only_auth = Colonnade::Security::AuthProvider.new
      hs_only_auth.configure_jwt("some-secret")
      expect_raises(Colonnade::Security::AuthenticationError, /Unsupported JWT algorithm/) do
        hs_only_auth.authenticate_jwt(rs_jwt, now: now)
      end

      # 7. Reject mismatched algorithm header (RSA signature claiming ES256)
      parts = rs_jwt.split('.')
      bad_alg_header = Base64.urlsafe_encode(%({"alg":"ES256","typ":"JWT","kid":"rsa-k1"}), padding: false)
      mismatched_jwt = "#{bad_alg_header}.#{parts[1]}.#{parts[2]}"
      expect_raises(Colonnade::Security::AuthenticationError, /Invalid JWT signature/) do
        json_auth.authenticate_jwt(mismatched_jwt, now: now)
      end

      # 8. Mixed HS256 + JWKS works simultaneously
      mixed_auth = Colonnade::Security::AuthProvider.new
      mixed_auth.configure_jwt(secret: "shared-hs-secret", jwks_provider: json_jwks)
      mixed_auth.authenticate_jwt(Colonnade::Security::AuthProvider.sign_jwt(claims, "shared-hs-secret"), now: now).tenant_id.should eq("acme-oidc")
      mixed_auth.authenticate_jwt(rs_jwt, now: now).tenant_id.should eq("acme-oidc")
      mixed_auth.authenticate_jwt(es_jwt, now: now).tenant_id.should eq("acme-oidc")
    end

    it "supports JWKS key rotation via unknown-kid refresh with DoS rate limiting and TTL refresh" do
      ec1_priv, _, ec1_x, ec1_y = TestKeyHelper.generate_ec_p256_keypair
      ec2_priv, _, ec2_x, ec2_y = TestKeyHelper.generate_ec_p256_keypair
      ec3_priv, _, ec3_x, ec3_y = TestKeyHelper.generate_ec_p256_keypair

      jwks_v1 = {"keys" => [{"kty" => "EC", "crv" => "P-256", "alg" => "ES256", "kid" => "k1", "x" => ec1_x, "y" => ec1_y}]}.to_json
      jwks_v2 = {"keys" => [
        {"kty" => "EC", "crv" => "P-256", "alg" => "ES256", "kid" => "k1", "x" => ec1_x, "y" => ec1_y},
        {"kty" => "EC", "crv" => "P-256", "alg" => "ES256", "kid" => "k2", "x" => ec2_x, "y" => ec2_y},
      ]}.to_json
      jwks_v3 = {"keys" => [
        {"kty" => "EC", "crv" => "P-256", "alg" => "ES256", "kid" => "k3", "x" => ec3_x, "y" => ec3_y},
      ]}.to_json

      current_doc = jwks_v1
      fetch_count = 0

      provider = Colonnade::Security::JwksProvider.new(
        jwks_url: "https://idp.example/.well-known/jwks.json",
        refresh_interval: 5.minutes,
        min_unknown_kid_refresh_interval: 30.seconds,
        fetcher: ->(_url : String) {
          fetch_count += 1
          current_doc
        },
      )

      auth = Colonnade::Security::AuthProvider.new
      auth.configure_jwt(jwks_provider: provider)

      t0 = Time.utc(2026, 6, 1, 12, 0, 0)
      claims = {
        "tenant_id" => JSON::Any.new("tenant-rot"),
        "roles"     => JSON::Any.new([JSON::Any.new("query")]),
        "exp"       => JSON::Any.new(t0.to_unix + 3600),
      }

      tok1 = Colonnade::Security::AsymmetricJwt.sign_es256(claims, ec1_priv, kid: "k1")
      tok2 = Colonnade::Security::AsymmetricJwt.sign_es256(claims, ec2_priv, kid: "k2")
      tok3 = Colonnade::Security::AsymmetricJwt.sign_es256(claims, ec3_priv, kid: "k3")

      # First verification triggers initial fetch (v1)
      auth.authenticate_jwt(tok1, now: t0).tenant_id.should eq("tenant-rot")
      fetch_count.should eq(1)

      # Subsequent verification within TTL uses cache
      auth.authenticate_jwt(tok1, now: t0 + 10.seconds).tenant_id.should eq("tenant-rot")
      fetch_count.should eq(1)

      # IdP rotates to v2 -> unknown kid "k2" triggers refresh immediately
      current_doc = jwks_v2
      auth.authenticate_jwt(tok2, now: t0 + 15.seconds).tenant_id.should eq("tenant-rot")
      fetch_count.should eq(2)

      # IdP rotates to v3 only 5 seconds later -> unknown kid "k3" is rate-limited (< 30s)
      current_doc = jwks_v3
      expect_raises(Colonnade::Security::AuthenticationError) do
        auth.authenticate_jwt(tok3, now: t0 + 20.seconds)
      end
      fetch_count.should eq(2)

      # After min_unknown_kid_refresh_interval (30s after t0+15s = t0+45s), refresh succeeds
      auth.authenticate_jwt(tok3, now: t0 + 46.seconds).tenant_id.should eq("tenant-rot")
      fetch_count.should eq(3)

      # After TTL (5 minutes) expires, automatic refresh occurs even for known kid
      auth.authenticate_jwt(tok3, now: t0 + 6.minutes).tenant_id.should eq("tenant-rot")
      fetch_count.should eq(4)
    end
  end

  describe Colonnade::Security::ControlPlaneStore do
    it "manages tenants, hashed API key lifecycles, rotation grace periods, quotas, persistence, reload!, and audit trail" do
      tmp_dir = File.tempname("colonnade_cp_spec")
      Dir.mkdir_p(tmp_dir)
      state_path = File.join(tmp_dir, "control_plane.json")

      begin
        backend_a = Colonnade::Security::FileControlPlaneBackend.new(state_path)
        auth_a = Colonnade::Security::AuthProvider.new
        quota_a = Colonnade::Security::QuotaEnforcer.new(
          Colonnade::Security::QuotaConfig.new(ingest_bytes_per_sec: 10_000_i64, max_concurrent_queries: 10)
        )
        audit_a = Colonnade::Security::AuditLog.new

        store_a = Colonnade::Security::ControlPlaneStore.new(
          backend: backend_a,
          auth_provider: auth_a,
          quota_enforcer: quota_a,
          audit_log: audit_a,
        )

        t0 = Time.utc(2026, 6, 1, 12, 0, 0)

        # Create tenant with retention and quota override
        tenant = store_a.create_tenant(
          tenant_id: "acme",
          display_name: "Acme Corp",
          retention_seconds: 86_400_i64 * 30,
          quota_override: Colonnade::Security::TenantQuota.new(
            ingest_bytes_per_sec: 500_i64,
            max_concurrent_queries: 1,
          ),
          actor: "admin-1",
          now: t0,
        )
        tenant.active?.should be_true
        store_a.tenant_retention("acme").should eq(30.days)
        quota_a.quota_for("acme").ingest_bytes_per_sec.should eq(500_i64)
        quota_a.quota_for("acme").max_concurrent_queries.should eq(1)

        # Duplicate tenant rejected
        expect_raises(Colonnade::Security::ControlPlaneError) do
          store_a.create_tenant("acme")
        end

        # Create API key -> returns hashed metadata + raw "sqk_..." secret
        key1, secret1 = store_a.create_api_key(
          tenant_id: "acme",
          name: "ingest-agent",
          roles: [Colonnade::Security::Role::Ingest, Colonnade::Security::Role::Query],
          scopes: ["otel:write"],
          actor: "admin-1",
          now: t0,
        )
        secret1.starts_with?("sqk_").should be_true
        key1.key_prefix.should eq(secret1[0, 12])
        key1.key_hash.should eq(Colonnade::Security::AuthProvider.hash_api_key(secret1))

        # Raw secret MUST NEVER appear in persisted JSON state!
        persisted_json = File.read(state_path)
        persisted_json.should_not contain(secret1)
        persisted_json.should contain(key1.key_hash)

        # Key authenticates immediately via synced AuthProvider
        ctx = auth_a.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{secret1}"}, Colonnade::Security::Role::Ingest, now: t0)
        ctx.tenant_id.should eq("acme")
        ctx.has_scope?("otel:write").should be_true

        # Rotate WITH 60-second grace period -> both old & new keys work during grace window
        key2, secret2 = store_a.rotate_api_key(key1.key_id, grace_period: 60.seconds, actor: "admin-1", now: t0 + 10.seconds)
        key2.rotated_from.should eq(key1.key_id)
        secret2.should_not eq(secret1)

        auth_a.authenticate_api_key(secret1, now: t0 + 30.seconds).should_not be_nil
        auth_a.authenticate_api_key(secret2, now: t0 + 30.seconds).should_not be_nil

        # After grace period expires (t0 + 70s), old key fails while new key still succeeds
        auth_a.authenticate_api_key(secret1, now: t0 + 71.seconds).should be_nil
        auth_a.authenticate_api_key(secret2, now: t0 + 71.seconds).should_not be_nil

        # Rotate WITHOUT grace period -> old key revoked immediately
        key3, secret3 = store_a.rotate_api_key(key2.key_id, grace_period: nil, actor: "admin-1", now: t0 + 80.seconds)
        store_a.get_api_key(key2.key_id).not_nil!.revoked?.should be_true
        auth_a.authenticate_api_key(secret2, now: t0 + 80.seconds).should be_nil
        auth_a.authenticate_api_key(secret3, now: t0 + 80.seconds).should_not be_nil

        # Suspend tenant -> keys immediately rejected by AuthProvider
        store_a.suspend_tenant("acme", actor: "admin-1", now: t0 + 90.seconds)
        store_a.get_tenant("acme").not_nil!.suspended?.should be_true
        auth_a.authenticate_api_key(secret3, now: t0 + 90.seconds).should be_nil

        # Re-activate tenant -> active key works again
        store_a.activate_tenant("acme", actor: "admin-1", now: t0 + 100.seconds)
        auth_a.authenticate_api_key(secret3, now: t0 + 100.seconds).should_not be_nil

        # Second node sharing the same FileControlPlaneBackend converges via reload!
        backend_b = Colonnade::Security::FileControlPlaneBackend.new(state_path)
        auth_b = Colonnade::Security::AuthProvider.new
        quota_b = Colonnade::Security::QuotaEnforcer.new(
          Colonnade::Security::QuotaConfig.new(ingest_bytes_per_sec: 10_000_i64, max_concurrent_queries: 10)
        )
        store_b = Colonnade::Security::ControlPlaneStore.new(
          backend: backend_b,
          auth_provider: auth_b,
          quota_enforcer: quota_b,
        )

        # Node B immediately recognizes key3, retention, and quota override
        store_b.tenant_retention("acme").should eq(30.days)
        quota_b.quota_for("acme").ingest_bytes_per_sec.should eq(500_i64)
        auth_b.authenticate_api_key(secret3, now: t0 + 105.seconds).not_nil!.tenant_id.should eq("acme")

        # Node A updates quota and revokes key3; Node B calls reload! and converges
        store_a.update_tenant(
          "acme",
          display_name: "Acme Enterprise",
          retention_seconds: 86_400_i64 * 90,
          quota_override: Colonnade::Security::TenantQuota.new(ingest_bytes_per_sec: 2_500_i64, max_concurrent_queries: 4),
          actor: "admin-1",
          now: t0 + 110.seconds,
        )
        store_a.revoke_api_key(key3.key_id, actor: "admin-1", now: t0 + 115.seconds)

        store_b.reload!(now: t0 + 120.seconds)
        store_b.get_tenant("acme").not_nil!.display_name.should eq("Acme Enterprise")
        store_b.tenant_retention("acme").should eq(90.days)
        quota_b.quota_for("acme").ingest_bytes_per_sec.should eq(2_500_i64)
        auth_b.authenticate_api_key(secret3, now: t0 + 120.seconds).should be_nil

        # Delete tenant cleans up tenant, keys, and quota override
        store_a.delete_tenant("acme", actor: "admin-1", now: t0 + 130.seconds).should be_true
        store_a.get_tenant("acme").should be_nil
        store_a.list_api_keys("acme").should be_empty
        quota_a.quota_for("acme").ingest_bytes_per_sec.should eq(10_000_i64) # reverted to default

        # Verify audit log recorded all mutations in an unbroken hash chain
        events = audit_a.recent(limit: 100)
        events.map(&.action).should eq([
          "tenant.create",
          "key.create",
          "key.rotate",
          "key.rotate",
          "tenant.update",
          "tenant.update",
          "tenant.update",
          "key.revoke",
          "tenant.delete",
        ])
        Colonnade::Security::AuditLog.verify_chain(events).should be_true

        # No leftover atomic temp files
        Dir.glob(File.join(tmp_dir, "*.tmp.*")).should be_empty
      ensure
        FileUtils.rm_rf(tmp_dir)
      end
    end

    it "supports standalone add_hashed_api_key and remove_hashed_api_key on AuthProvider" do
      auth = Colonnade::Security::AuthProvider.new
      raw = "sqk_manual_test_secret_123456"
      hash = Colonnade::Security::AuthProvider.hash_api_key(raw)
      exp = Time.utc(2026, 6, 1, 13, 0, 0)

      auth.add_hashed_api_key(
        key_id: "k-manual",
        key_hash: hash,
        tenant_id: "tenant-x",
        roles: [Colonnade::Security::Role::Query],
        expires_at: exp,
      )

      ctx = auth.authenticate_api_key(raw, now: exp - 1.minute)
      ctx.should_not be_nil
      ctx.not_nil!.tenant_id.should eq("tenant-x")
      ctx.not_nil!.principal.should eq("apikey:k-manual")

      # Expired
      auth.authenticate_api_key(raw, now: exp + 1.second).should be_nil

      # Removed
      auth.remove_hashed_api_key("k-manual").should be_true
      auth.authenticate_api_key(raw, now: exp - 1.minute).should be_nil
    end
  end

  describe Colonnade::Security::AuditLog do
    it "maintains a tamper-evident SHA-256 hash chain, filters recent events, and persists JSONL via FileAuditSink" do
      tmp_dir = File.tempname("colonnade_audit_spec")
      Dir.mkdir_p(tmp_dir)
      log_path = File.join(tmp_dir, "audit.jsonl")

      begin
        file_sink = Colonnade::Security::FileAuditSink.new(log_path)
        forwarded = [] of String
        cb_sink = Colonnade::Security::CallbackAuditSink.new { |line| forwarded << line }

        audit = Colonnade::Security::AuditLog.new(sink: file_sink, max_memory_entries: 4)
        cb_audit = Colonnade::Security::AuditLog.new(sink: cb_sink)

        t0 = Time.utc(2026, 6, 1, 12, 0, 0)
        e1 = audit.record(action: "auth.failure", actor: "anonymous", tenant_id: "acme", resource: "/v1/sql", outcome: "denied", details: {"reason" => "bad_sig"}, timestamp: t0)
        e2 = audit.record(action: "rule.create", actor: "alice", tenant_id: "acme", resource: "rule:high-cpu", outcome: "success", details: {"expr" => "cpu > 90"}, timestamp: t0 + 1.second)
        e3 = audit.record(action: "pitr.restore", actor: "bob", tenant_id: "beta", resource: "snapshot:42", outcome: "success", details: {"target" => "2026-06-01T11:00:00Z"}, timestamp: t0 + 2.seconds)
        e4 = audit.record(action: "rule.delete", actor: "alice", tenant_id: "acme", resource: "rule:high-cpu", outcome: "success", timestamp: t0 + 3.seconds)
        e5 = audit.record(action: "key.revoke", actor: "admin", tenant_id: "beta", resource: "apikey:k9", outcome: "success", timestamp: t0 + 4.seconds)

        file_sink.close

        # Ring buffer bounded to 4 entries (e1 evicted from memory)
        audit.size.should eq(4)
        audit.sequence.should eq(5_i64)
        e1.prev_hash.should eq(Colonnade::Security::AuditLog::GENESIS_HASH)
        e2.prev_hash.should eq(e1.entry_hash)
        e5.entry_hash.should eq(audit.last_hash)

        # Filtering by tenant and action
        audit.recent(limit: 10, tenant_id: "acme").map(&.seq).should eq([2_i64, 4_i64])
        audit.recent(limit: 10, action: "pitr.restore").map(&.seq).should eq([3_i64])
        audit.recent(limit: 2).map(&.seq).should eq([4_i64, 5_i64])

        # Verify chain persisted to disk via FileAuditSink (all 5 entries intact!)
        lines = File.read_lines(log_path)
        lines.size.should eq(5)
        reloaded = lines.map { |l| Colonnade::Security::AuditEntry.from_json(l) }
        Colonnade::Security::AuditLog.verify_chain(reloaded).should be_true

        # Tampering with any field breaks verify_chain
        tampered = reloaded.dup
        orig = tampered[2]
        tampered[2] = Colonnade::Security::AuditEntry.new(
          seq: orig.seq,
          timestamp: orig.timestamp,
          action: orig.action,
          actor: "mallory", # tampered actor!
          tenant_id: orig.tenant_id,
          resource: orig.resource,
          outcome: orig.outcome,
          details: orig.details,
          prev_hash: orig.prev_hash,
          entry_hash: orig.entry_hash,
        )
        Colonnade::Security::AuditLog.verify_chain(tampered).should be_false

        # Deleting a middle entry breaks verify_chain
        missing_middle = [reloaded[0], reloaded[1], reloaded[3], reloaded[4]]
        Colonnade::Security::AuditLog.verify_chain(missing_middle).should be_false

        # CallbackAuditSink receives JSONL lines
        cb_audit.record(action: "tenant.create", actor: "sys", tenant_id: "gamma", resource: "tenant:gamma")
        forwarded.size.should eq(1)
        Colonnade::Security::AuditEntry.from_json(forwarded[0]).tenant_id.should eq("gamma")
      ensure
        FileUtils.rm_rf(tmp_dir)
      end
    end
  end
end
