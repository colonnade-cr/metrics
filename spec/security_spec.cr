require "./spec_helper"

describe Colonnade::Security do
  describe Colonnade::Security::TenantContext do
    it "checks roles and admin privileges" do
      ctx = Colonnade::Security::TenantContext.new(
        tenant_id: "acme",
        project_id: "prod",
        principal: "svc-ingest",
        roles: Set{Colonnade::Security::Role::Ingest},
        scopes: Set{"otel:write"},
      )
      ctx.can_ingest?.should be_true
      ctx.can_query?.should be_false
      ctx.admin?.should be_false
      ctx.has_scope?("otel:write").should be_true
      ctx.has_scope?("sql:read").should be_false

      admin = Colonnade::Security::TenantContext.new(
        tenant_id: "root",
        roles: Set{Colonnade::Security::Role::Admin},
      )
      admin.admin?.should be_true
      admin.can_ingest?.should be_true
      admin.can_query?.should be_true
      admin.has_scope?("anything").should be_true
    end
  end

  describe Colonnade::Security::AuthProvider do
    it "authenticates scoped API keys with constant-time comparison and enforces RBAC" do
      auth = Colonnade::Security::AuthProvider.new
      auth.add_api_key("ingest-secret-1", "tenant-a", [Colonnade::Security::Role::Ingest], project_id: "p1")
      auth.add_api_key("query-secret-2", "tenant-b", [Colonnade::Security::Role::Query])
      auth.add_api_key("admin-secret-3", "platform", [Colonnade::Security::Role::Admin])

      # Never trusts unauthenticated tenant headers
      unauth_headers = HTTP::Headers{"X-Scope-OrgID" => "tenant-a", "X-Tenant-Id" => "tenant-a"}
      expect_raises(Colonnade::Security::AuthenticationError) do
        auth.authenticate_http(unauth_headers, Colonnade::Security::Role::Ingest)
      end

      # Valid ingest key via Authorization: Bearer
      headers = HTTP::Headers{"Authorization" => "Bearer ingest-secret-1"}
      ctx = auth.authenticate_http(headers, Colonnade::Security::Role::Ingest)
      ctx.tenant_id.should eq("tenant-a")
      ctx.project_id.should eq("p1")
      ctx.can_ingest?.should be_true

      # Wrong role -> AuthorizationError
      expect_raises(Colonnade::Security::AuthorizationError) do
        auth.authenticate_http(headers, Colonnade::Security::Role::Query)
      end

      # Non-admin key attempting X-Scope-OrgID spoofing -> AuthorizationError
      spoof_headers = HTTP::Headers{
        "X-API-Key"     => "ingest-secret-1",
        "X-Scope-OrgID" => "tenant-b",
      }
      expect_raises(Colonnade::Security::AuthorizationError) do
        auth.authenticate_http(spoof_headers, Colonnade::Security::Role::Ingest)
      end

      # Same tenant header matching key's own tenant is allowed
      same_headers = HTTP::Headers{
        "X-API-Key"   => "ingest-secret-1",
        "X-Tenant-Id" => "tenant-a",
      }
      auth.authenticate_http(same_headers).tenant_id.should eq("tenant-a")

      # Admin key CAN override tenant via X-Scope-OrgID
      admin_headers = HTTP::Headers{
        "Authorization" => "ApiKey admin-secret-3",
        "X-Scope-OrgID" => "tenant-z",
      }
      admin_ctx = auth.authenticate_http(admin_headers, Colonnade::Security::Role::Query)
      admin_ctx.tenant_id.should eq("tenant-z")
      admin_ctx.admin?.should be_true
    end

    it "validates HS256 JWT signature, exp, nbf, iss, aud, tenant_id, and roles" do
      secret = "super-secret-signing-key-256bit"
      auth = Colonnade::Security::AuthProvider.new
      auth.configure_jwt(secret, issuer: "https://auth.colonnade.dev", audience: "colonnade-api", leeway_seconds: 5_i64)

      now = Time.utc(2026, 6, 1, 12, 0, 0)
      valid_claims = {
        "sub"        => JSON::Any.new("user-42"),
        "iss"        => JSON::Any.new("https://auth.colonnade.dev"),
        "aud"        => JSON::Any.new([JSON::Any.new("colonnade-api"), JSON::Any.new("other")]),
        "iat"        => JSON::Any.new(now.to_unix - 10),
        "nbf"        => JSON::Any.new(now.to_unix - 5),
        "exp"        => JSON::Any.new(now.to_unix + 300),
        "tenant_id"  => JSON::Any.new("acme-corp"),
        "project_id" => JSON::Any.new("observability"),
        "roles"      => JSON::Any.new([JSON::Any.new("ingest"), JSON::Any.new("query")]),
        "scopes"     => JSON::Any.new("metrics:read traces:write"),
      }
      jwt = Colonnade::Security::AuthProvider.sign_jwt(valid_claims, secret)

      ctx = auth.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{jwt}"}, Colonnade::Security::Role::Query, now: now)
      ctx.tenant_id.should eq("acme-corp")
      ctx.project_id.should eq("observability")
      ctx.principal.should eq("user-42")
      ctx.can_ingest?.should be_true
      ctx.can_query?.should be_true
      ctx.has_scope?("metrics:read").should be_true

      # Tampered signature fails
      bad_sig = jwt[0...-4] + "AAAA"
      expect_raises(Colonnade::Security::AuthenticationError) do
        auth.authenticate_jwt(bad_sig, now: now)
      end

      # Expired JWT fails
      expired_claims = valid_claims.merge({"exp" => JSON::Any.new(now.to_unix - 100)})
      expired_jwt = Colonnade::Security::AuthProvider.sign_jwt(expired_claims, secret)
      expect_raises(Colonnade::Security::AuthenticationError, /expired/) do
        auth.authenticate_jwt(expired_jwt, now: now)
      end

      # Not-yet-valid JWT (nbf in future) fails
      future_claims = valid_claims.merge({"nbf" => JSON::Any.new(now.to_unix + 100)})
      future_jwt = Colonnade::Security::AuthProvider.sign_jwt(future_claims, secret)
      expect_raises(Colonnade::Security::AuthenticationError, /not yet valid/) do
        auth.authenticate_jwt(future_jwt, now: now)
      end

      # Wrong issuer fails
      wrong_iss = valid_claims.merge({"iss" => JSON::Any.new("https://evil.example")})
      expect_raises(Colonnade::Security::AuthenticationError, /issuer/) do
        auth.authenticate_jwt(Colonnade::Security::AuthProvider.sign_jwt(wrong_iss, secret), now: now)
      end

      # Wrong audience fails
      wrong_aud = valid_claims.merge({"aud" => JSON::Any.new("wrong-aud")})
      expect_raises(Colonnade::Security::AuthenticationError, /audience/) do
        auth.authenticate_jwt(Colonnade::Security::AuthProvider.sign_jwt(wrong_aud, secret), now: now)
      end
    end
  end

  describe Colonnade::Security::QuotaEnforcer do
    it "enforces ingest byte/event token buckets, active series cap, query concurrency, and memory/scan budgets" do
      enforcer = Colonnade::Security::QuotaEnforcer.new(
        Colonnade::Security::QuotaConfig.new(
          ingest_bytes_per_sec: 1000_i64,
          ingest_events_per_sec: 10_i64,
          max_active_series: 2_i64,
          max_concurrent_queries: 1,
          max_query_memory_bytes: 1024_i64,
          max_query_scan_bytes: 4096_i64,
        )
      )

      t0 = Time.instant
      enforcer.check_ingest!("t1", bytes: 600_i64, events: 5_i64, now: t0)
      enforcer.check_ingest!("t1", bytes: 400_i64, events: 5_i64, now: t0)

      # Exceeds bytes/events bucket
      err = expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.check_ingest!("t1", bytes: 500_i64, events: 1_i64, now: t0)
      end
      err.http_status_code.should eq(429)
      err.grpc_status_code.should eq(8)
      err.retry_after_seconds.should be >= 1

      # Active series cardinality cap
      enforcer.check_series!("t1", 101_u64)
      enforcer.check_series!("t1", 102_u64)
      enforcer.check_series!("t1", 101_u64) # existing series allowed
      enforcer.active_series_count("t1").should eq(2_i64)
      expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.check_series!("t1", 103_u64)
      end

      # Query concurrency semaphore
      enforcer.with_query_slot("t1") do
        enforcer.active_queries("t1").should eq(1)
        expect_raises(Colonnade::Security::QuotaExceededError) do
          enforcer.acquire_query_slot!("t1")
        end
      end
      enforcer.active_queries("t1").should eq(0)

      # Memory & scan-byte budgets
      enforcer.check_query_memory!("t1", 1024_i64)
      expect_raises(Colonnade::Security::QuotaExceededError) { enforcer.check_query_memory!("t1", 2048_i64) }
      enforcer.check_query_scan_bytes!("t1", 4096_i64)
      expect_raises(Colonnade::Security::QuotaExceededError) { enforcer.check_query_scan_bytes!("t1", 8192_i64) }

      # Combined enforce_query_budgets! helper
      enforcer.enforce_query_budgets!("t1", memory_bytes: 1024_i64, scan_bytes: 4096_i64)
      mem_err = expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.enforce_query_budgets!("t1", memory_bytes: 2048_i64, scan_bytes: 100_i64)
      end
      mem_err.resource.should eq("query_memory")
      scan_err = expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.enforce_query_budgets!("t1", memory_bytes: 100_i64, scan_bytes: 8192_i64)
      end
      scan_err.resource.should eq("query_scan_bytes")
    end

    it "scales global per-tenant rate and concurrency quotas by ceil(limit / cluster_node_count)" do
      enforcer = Colonnade::Security::QuotaEnforcer.new(
        Colonnade::Security::QuotaConfig.new(
          ingest_bytes_per_sec: 1000_i64,
          ingest_events_per_sec: 10_i64,
          max_concurrent_queries: 5,
        )
      )
      enforcer.cluster_node_count.should eq(1)

      # Scale to 3 nodes: bytes=ceil(1000/3)=334, events=ceil(10/3)=4, queries=ceil(5/3)=2
      enforcer.set_cluster_node_count(3).should eq(3)
      enforcer.cluster_node_count.should eq(3)

      t0 = Time.instant
      enforcer.check_ingest!("t1", bytes: 334_i64, events: 4_i64, now: t0)
      err_bytes = expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.check_ingest!("t1", bytes: 1_i64, events: 0_i64, now: t0)
      end
      err_bytes.resource.should eq("ingest_bytes")
      err_bytes.limit.should eq(334_i64)

      err_events = expect_raises(Colonnade::Security::QuotaExceededError) do
        enforcer.check_ingest!("t1", bytes: 0_i64, events: 1_i64, now: t0)
      end
      err_events.resource.should eq("ingest_events")
      err_events.limit.should eq(4_i64)

      # Query concurrency cap scales to ceil(5/3) = 2
      p1 = enforcer.acquire_query_slot!("t1")
      p2 = enforcer.acquire_query_slot!("t1")
      begin
        q_err = expect_raises(Colonnade::Security::QuotaExceededError) do
          enforcer.acquire_query_slot!("t1")
        end
        q_err.resource.should eq("query_concurrency")
        q_err.limit.should eq(2_i64)
      ensure
        p1.release
        p2.release
      end

      # Dynamic rescaling via cluster_node_count= reconfigures existing tenant buckets
      enforcer.cluster_node_count = 1
      enforcer.cluster_node_count.should eq(1)
      enforcer.check_ingest!("t1", bytes: 1000_i64, events: 10_i64, now: t0)

      # Values < 1 clamp safely to 1
      enforcer.set_cluster_node_count(0).should eq(1)
      enforcer.cluster_node_count.should eq(1)
    end
  end

  describe Colonnade::Security::UsageMeter do
    it "records per-tenant atomic counters and exports Prometheus and JSON billing summaries" do
      meter = Colonnade::Security::UsageMeter.new
      meter.record_ingest("acme", bytes: 1200_i64, spans: 10_i64, logs: 20_i64, datapoints: 30_i64, profiles: 2_i64)
      meter.set_stored_cold_bytes("acme", 500_000_i64)
      meter.record_query("acme", queried_bytes: 8192_i64)
      meter.record_query("acme", queried_bytes: 4096_i64)

      snap = meter.snapshot("acme")
      snap.ingested_bytes.should eq(1200_i64)
      snap.ingested_spans.should eq(10_i64)
      snap.ingested_logs.should eq(20_i64)
      snap.ingested_datapoints.should eq(30_i64)
      snap.ingested_profiles.should eq(2_i64)
      snap.stored_cold_bytes.should eq(500_000_i64)
      snap.queried_bytes.should eq(12_288_i64)
      snap.query_count.should eq(2_i64)

      prom = meter.to_prometheus
      prom.should contain(%(colonnade_tenant_ingested_bytes_total{tenant="acme"} 1200))
      prom.should contain(%(colonnade_tenant_ingested_profiles_total{tenant="acme"} 2))
      prom.should contain(%(colonnade_tenant_queries_total{tenant="acme"} 2))

      billing = JSON.parse(meter.to_billing_json)
      billing["tenant_count"].as_i.should eq(1)
      billing["totals"]["ingested_bytes"].as_i64.should eq(1200_i64)
      billing["tenants"][0]["tenant_id"].as_s.should eq("acme")

      # Multi-tenant scoped billing JSON emits ONLY the requested tenant!
      meter.record_ingest("beta", bytes: 9999_i64, spans: 50_i64)
      meter.record_query("beta", queried_bytes: 2048_i64)

      all_billing = JSON.parse(meter.to_billing_json)
      all_billing["tenant_count"].as_i.should eq(2)
      all_billing["totals"]["ingested_bytes"].as_i64.should eq(11_199_i64)

      acme_only = JSON.parse(meter.to_billing_json(tenant_id: "acme"))
      acme_only["tenant_count"].as_i.should eq(1)
      acme_only["totals"]["ingested_bytes"].as_i64.should eq(1200_i64)
      acme_only["tenants"].as_a.size.should eq(1)
      acme_only["tenants"][0]["tenant_id"].as_s.should eq("acme")

      # Positional String tenant_id and positional Time backward-compat both work
      beta_only = JSON.parse(meter.to_billing_json("beta"))
      beta_only["tenant_count"].as_i.should eq(1)
      beta_only["totals"]["ingested_bytes"].as_i64.should eq(9999_i64)
      beta_only["tenants"][0]["tenant_id"].as_s.should eq("beta")

      t_fixed = Time.utc(2026, 6, 1, 0, 0, 0)
      at_billing = JSON.parse(meter.to_billing_json(t_fixed))
      at_billing["generated_at"].as_s.should eq(t_fixed.to_rfc3339)
      at_billing["tenant_count"].as_i.should eq(2)
    end
  end
end
