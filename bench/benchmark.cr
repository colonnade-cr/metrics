require "json"
require "../src/queryflow-metrics"

private struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

private struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

private def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 10,
  &block : -> Nil
) : BenchResult
  warmup.times { block.call }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    block.call
    samples << (Time.instant - t0).total_milliseconds
  end

  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = ((samples.size - 1) * 0.95).ceil.to_i
  p95_ms = samples[Math.min(p95_idx, samples.size - 1)]

  ops_per_sec = median_ms > 0.0 ? 1000.0 / median_ms : 0.0
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: iterations,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

private def print_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
    return
  end

  puts "=== #{report.shard} benchmarks ==="
  puts "%-34s %5s %10s %10s %10s %14s %s" % {"benchmark", "iters", "min(ms)", "med(ms)", "p95(ms)", "throughput", "unit"}
  puts "-" * 96
  report.benchmarks.each do |b|
    puts "%-34s %5d %10.3f %10.3f %10.3f %14.1f %s" % {
      b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.items_per_sec, b.unit,
    }
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64

# 1. HS256 JWT verification (10k tokens/iter)
secret = "queryflow-bench-hs256-signing-secret-256bit-key"
auth = QueryFlow::Security::AuthProvider.new
auth.configure_jwt(secret, issuer: "https://auth.queryflow.dev", audience: "queryflow-api", leeway_seconds: 5_i64)
jwt_now = Time.utc(2026, 6, 1, 12, 0, 0)

tokens = Array(String).new(16) do |i|
  claims = {
    "sub"        => JSON::Any.new("svc-worker-#{i}"),
    "iss"        => JSON::Any.new("https://auth.queryflow.dev"),
    "aud"        => JSON::Any.new("queryflow-api"),
    "iat"        => JSON::Any.new(jwt_now.to_unix - 10),
    "nbf"        => JSON::Any.new(jwt_now.to_unix - 5),
    "exp"        => JSON::Any.new(jwt_now.to_unix + 3600),
    "tenant_id"  => JSON::Any.new("tenant-#{i}"),
    "project_id" => JSON::Any.new("prod"),
    "roles"      => JSON::Any.new([JSON::Any.new("ingest"), JSON::Any.new("query")]),
    "scopes"     => JSON::Any.new("metrics:read traces:write"),
  }
  QueryFlow::Security::AuthProvider.sign_jwt(claims, secret)
end

results << run_bench("auth_jwt_hs256_verify_10k", 10_000_i64, "tokens/s", warmup: 2, iterations: 10) do
  local = 0_i64
  10_000.times do |i|
    ctx = auth.authenticate_jwt(tokens[i & 15], now: jwt_now)
    local &+= ctx.tenant_id.bytesize
  end
  sink &+= local
end

# 2. Multi-tenant QuotaEnforcer rate-limit checks (100k ops/iter)
enforcer = QueryFlow::Security::QuotaEnforcer.new(
  QueryFlow::Security::QuotaConfig.new(
    ingest_bytes_per_sec: 100_000_000_000_000_i64,
    ingest_events_per_sec: 100_000_000_000_i64,
    max_active_series: 1_000_000_i64,
    max_concurrent_queries: 1_000,
    max_query_memory_bytes: 1_073_741_824_i64,
    max_query_scan_bytes: 10_737_418_240_i64,
  )
)
tenants = Array(String).new(64) { |i| "tenant-#{i}" }
quota_t0 = Time.instant
quota_tick = 0_i64

results << run_bench("quota_enforcer_check_100k", 100_000_i64, "ops/s", warmup: 2, iterations: 10) do
  now = quota_t0 + quota_tick.seconds
  quota_tick += 1
  100_000.times do |i|
    enforcer.check_ingest!(tenants[i & 63], bytes: 512_i64, events: 4_i64, now: now)
  end
  sink &+= quota_tick
end

# 3. SHA-256 hash-chained AuditLog record + verify_chain (10k entries/iter)
audit_t0 = Time.utc(2026, 6, 1, 12, 0, 0)
actions = ["auth.success", "query.sql", "rule.create", "key.rotate"]
actors = ["svc-ingest", "alice", "bob", "admin"]
resources = ["/v1/traces", "/v1/sql", "rule:latency-p99", "apikey:k42"]
details_pool = [
  {"region" => "us-east-1"},
  {"rows" => "4096"},
  {"expr" => "p95 > 500ms"},
  {"grace" => "60s"},
]

results << run_bench("audit_log_hash_chain_10k", 10_000_i64, "entries/s", warmup: 2, iterations: 10) do
  audit = QueryFlow::Security::AuditLog.new(max_memory_entries: 10_000)
  10_000.times do |i|
    idx = i & 3
    audit.record(
      action: actions[idx],
      actor: actors[idx],
      tenant_id: tenants[i & 63],
      resource: resources[idx],
      outcome: "success",
      details: details_pool[idx],
      timestamp: audit_t0 + i.milliseconds,
    )
  end
  entries = audit.recent(limit: 10_000)
  ok = QueryFlow::Security::AuditLog.verify_chain(entries)
  raise "Audit chain verification failed!" unless ok
  sink &+= entries.size
end

raise "unreachable" if sink == -1_i64
print_report(BenchReport.new("queryflow-metrics", results), json_mode)
