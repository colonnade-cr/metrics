# Standalone official Prometheus `promtool` interoperability validation suite
# for `querious-metrics`.
#
# Run from `shards/querious-metrics`:
#   crystal run -Dexecution_context interop/validate.cr
#
# Optional environment overrides:
#   CONTAINER_CLI     - force `docker` or `container` (auto-detected by default)
#   PROMETHEUS_IMAGE  - container image (default: prom/prometheus:latest)

require "../src/querious-metrics"

PROMETHEUS_IMAGE = ENV["PROMETHEUS_IMAGE"]? || "prom/prometheus:latest"

class ValidationRunner
  getter passed = 0
  getter failed = 0
  getter failures = [] of String

  def section(name : String, &) : Nil
    print "  [RUN ] #{name} ... "
    STDOUT.flush
    t0 = Time.instant
    begin
      yield
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @passed += 1
      puts "PASS (#{elapsed_ms}ms)"
    rescue ex
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @failed += 1
      msg = "#{name}: #{ex.class}: #{ex.message}"
      @failures << msg
      puts "FAIL (#{elapsed_ms}ms)"
      puts "         #{ex.class}: #{ex.message}"
      if bt = ex.backtrace?
        bt.first(8).each { |line| puts "           #{line}" }
      end
    end
    STDOUT.flush
  end

  def assert(cond : Bool, msg : String) : Nil
    raise "Assertion failed: #{msg}" unless cond
  end

  def assert_eq(actual, expected, msg : String = "") : Nil
    unless actual == expected
      prefix = msg.empty? ? "" : "#{msg}: "
      raise "Assertion failed: #{prefix}expected #{expected.inspect}, got #{actual.inspect}"
    end
  end
end

def run_cmd(cmd : String, args : Array(String), stdin_text : String? = nil) : {Int32, String, String}
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = if text = stdin_text
             Process.run(cmd, args, input: IO::Memory.new(text), output: out_io, error: err_io)
           else
             Process.run(cmd, args, output: out_io, error: err_io)
           end
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def detect_container_cli : String
  if env_cli = ENV["CONTAINER_CLI"]?
    cli = env_cli.strip
    return cli unless cli.empty?
  end
  if Process.find_executable("docker")
    code, _, _ = run_cmd("docker", ["info"])
    return "docker" if code == 0
  end
  if Process.find_executable("container")
    code, _, _ = run_cmd("container", ["ls"])
    return "container" if code == 0
  end
  raise "No container CLI found (tried `docker` and `container`; set CONTAINER_CLI to override)"
end

def prom_escape_label(value : String) : String
  value.gsub('\\', "\\\\").gsub('"', "\\\"").gsub('\n', "\\n")
end

def run_promtool(cli : String, container_name : String, promtool_args : Array(String), stdin_text : String) : {Int32, String, String}
  args = [
    "run", "--rm", "-i",
    "--name", container_name,
    "--entrypoint", "/bin/promtool",
    PROMETHEUS_IMAGE,
  ] + promtool_args
  begin
    run_cmd(cli, args, stdin_text: stdin_text)
  ensure
    run_cmd(cli, ["rm", "-f", container_name])
  end
end

# Formats `QueryRegistry` operator snapshots and query duration observations
# into standard Prometheus text exposition format (0.0.4) including counters,
# gauges, and a latency histogram.
def export_execution_metrics_prometheus(registry : Querious::Metrics::QueryRegistry) : String
  snaps = registry.all_snapshots
  queries = registry.queries
  buckets = [0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0]

  String.build do |io|
    io << "# HELP querious_operator_output_rows_total Total rows emitted by a physical query operator.\n"
    io << "# TYPE querious_operator_output_rows_total counter\n"
    snaps.each do |qid, snap|
      io << %(querious_operator_output_rows_total{query_id="#{prom_escape_label(qid)}",operator="#{prom_escape_label(snap.operator_name)}",partition="#{snap.partition}"} ) << snap.output_rows << '\n'
    end

    io << "# HELP querious_operator_output_batches_total Total record batches emitted by a physical query operator.\n"
    io << "# TYPE querious_operator_output_batches_total counter\n"
    snaps.each do |qid, snap|
      io << %(querious_operator_output_batches_total{query_id="#{prom_escape_label(qid)}",operator="#{prom_escape_label(snap.operator_name)}",partition="#{snap.partition}"} ) << snap.output_batches << '\n'
    end

    io << "# HELP querious_operator_compute_seconds_total Cumulative compute seconds spent in a physical query operator.\n"
    io << "# TYPE querious_operator_compute_seconds_total counter\n"
    snaps.each do |qid, snap|
      secs = snap.elapsed_compute_ns.to_f64 / 1_000_000_000.0
      io << %(querious_operator_compute_seconds_total{query_id="#{prom_escape_label(qid)}",operator="#{prom_escape_label(snap.operator_name)}",partition="#{snap.partition}"} ) << sprintf("%.9f", secs) << '\n'
    end

    io << "# HELP querious_operator_peak_memory_bytes Peak off-GC memory bytes observed for a physical query operator.\n"
    io << "# TYPE querious_operator_peak_memory_bytes gauge\n"
    snaps.each do |qid, snap|
      io << %(querious_operator_peak_memory_bytes{query_id="#{prom_escape_label(qid)}",operator="#{prom_escape_label(snap.operator_name)}",partition="#{snap.partition}"} ) << snap.peak_memory_bytes << '\n'
    end

    io << "# HELP querious_query_duration_seconds Query end-to-end execution duration in seconds.\n"
    io << "# TYPE querious_query_duration_seconds histogram\n"
    counts = Array(Int64).new(buckets.size, 0_i64)
    total_count = 0_i64
    total_sum = 0.0
    queries.each do |rec|
      sec = rec.duration_ns.to_f64 / 1_000_000_000.0
      total_count += 1_i64
      total_sum += sec
      buckets.each_with_index do |bound, idx|
        counts[idx] += 1_i64 if sec <= bound
      end
    end
    buckets.each_with_index do |bound, idx|
      io << %(querious_query_duration_seconds_bucket{state="completed",le="#{bound}"} ) << counts[idx] << '\n'
    end
    io << %(querious_query_duration_seconds_bucket{state="completed",le="+Inf"} ) << total_count << '\n'
    io << %(querious_query_duration_seconds_sum{state="completed"} ) << sprintf("%.9f", total_sum) << '\n'
    io << %(querious_query_duration_seconds_count{state="completed"} ) << total_count << '\n'
  end
end

def format_prom_duration(span : Time::Span) : String
  secs = span.total_seconds.to_i64
  secs <= 0 ? "0s" : "#{secs}s"
end

cli = detect_container_cli
container_prefix = "querious-promtool-interop-#{Process.pid}-#{Random.rand(100_000)}"
inv_counter = 0
next_cname = -> do
  inv_counter += 1
  "#{container_prefix}-#{inv_counter}"
end

puts "=== querious-metrics Official Prometheus promtool Interop Validation ==="
puts "Container CLI : #{cli}"
puts "Image         : #{PROMETHEUS_IMAGE}"
STDOUT.flush

runner = ValidationRunner.new
pool = Querious::Columnar::MemoryPool.new
session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
sales_tbl : Querious::MemoryTable? = nil
rules_engine : Querious::Rules::RulesEngine? = nil

begin
  # 1. UsageMeter#to_prometheus (empty + multi-tenant counters, gauges, special-char escaping)
  runner.section("1. UsageMeter#to_prometheus (counters, gauges, label escaping) via promtool check metrics") do
    empty_meter = Querious::Security::UsageMeter.new
    empty_prom = empty_meter.to_prometheus
    code, out_s, err_s = run_promtool(cli, next_cname.call, ["check", "metrics"], empty_prom)
    runner.assert_eq(code, 0, "empty UsageMeter#to_prometheus failed promtool (stdout=#{out_s}, stderr=#{err_s})")

    meter = Querious::Security::UsageMeter.new
    tenants = [
      {"acme-prod", 1_048_576_i64, 1_250_i64, 4_800_i64, 9_600_i64, 120_i64, 52_428_800_i64, 65_536_i64, 12_i64},
      {"beta_team", 262_144_i64, 300_i64, 950_i64, 1_400_i64, 0_i64, 8_388_608_i64, 16_384_i64, 4_i64},
      {"org \"quoted\" \\ slash\nline2", 4_096_i64, 5_i64, 15_i64, 25_i64, 3_i64, 131_072_i64, 2_048_i64, 2_i64},
      {"café/日本語", 8_192_i64, 12_i64, 34_i64, 56_i64, 7_i64, 262_144_i64, 4_096_i64, 3_i64},
    ]

    tenants.each do |tid, bytes, spans, logs, dps, profs, cold, qbytes, qcnt|
      meter.record_ingest(tid, bytes: bytes, spans: spans, logs: logs, datapoints: dps, profiles: profs)
      meter.set_stored_cold_bytes(tid, cold)
      meter.record_query(tid, queried_bytes: qbytes, count: qcnt)
    end

    prom_text = meter.to_prometheus
    runner.assert(prom_text.includes?("# HELP querious_tenant_ingested_bytes_total "), "HELP line present")
    runner.assert(prom_text.includes?("# TYPE querious_tenant_ingested_bytes_total counter"), "TYPE counter present")
    runner.assert(prom_text.includes?("# TYPE querious_tenant_stored_cold_bytes gauge"), "TYPE gauge present")
    runner.assert(
      prom_text.includes?(%(tenant="org \\"quoted\\" \\\\ slash\\nline2")),
      "label special characters escaped per Prometheus 0.0.4 spec",
    )

    code2, out2, err2 = run_promtool(cli, next_cname.call, ["check", "metrics", "--extended"], prom_text)
    runner.assert_eq(code2, 0, "UsageMeter#to_prometheus failed promtool (stdout=#{out2}, stderr=#{err2})")
    runner.assert(out2.includes?("querious_tenant_ingested_bytes_total"), "extended output lists counter metric")
    runner.assert(out2.includes?("querious_tenant_stored_cold_bytes"), "extended output lists gauge metric")
    runner.assert(out2.includes?("Total") && out2.includes?("32"), "extended cardinality total == 32 (8 families x 4 tenants): #{out2}")
  end

  # 2. Real Querious::Session instrumented execution metrics + histogram -> promtool check metrics
  runner.section("2. Real Querious::Session execution metrics + histogram via promtool check metrics") do
    registry = session.register_system_schema

    sales_schema = Querious::Columnar::Schema.new([
      Querious::Columnar::Field.new("region", Querious::Columnar::DataType.utf8_view, nullable: false),
      Querious::Columnar::Field.new("amount", Querious::Columnar::DataType.float64, nullable: false),
      Querious::Columnar::Field.new("qty", Querious::Columnar::DataType.int64, nullable: false),
    ])

    b1 = Querious::Columnar::RecordBatch.new(sales_schema, [
      Querious::Columnar::Utf8ViewArray.from_values(["east", "west", "east"], pool: pool),
      Querious::Columnar::Float64Array.from_values([40.0, 120.0, 80.0], pool: pool),
      Querious::Columnar::Int64Array.from_values([2_i64, 1_i64, 3_i64], pool: pool),
    ] of Querious::Columnar::ColumnArray)
    b2 = Querious::Columnar::RecordBatch.new(sales_schema, [
      Querious::Columnar::Utf8ViewArray.from_values(["north", "west", "south"], pool: pool),
      Querious::Columnar::Float64Array.from_values([15.0, 60.0, 50.0], pool: pool),
      Querious::Columnar::Int64Array.from_values([1_i64, 2_i64, 2_i64], pool: pool),
    ] of Querious::Columnar::ColumnArray)

    sales_tbl = session.register_batches("sales", sales_schema, [b1, b2])

    usage_meter = Querious::Security::UsageMeter.new

    q1_sql = <<-SQL
      SELECT region, SUM(amount * qty) AS revenue, COUNT(*) AS orders
      FROM sales
      WHERE amount >= 20.0
      GROUP BY region
      ORDER BY revenue DESC
    SQL
    q1_batches, explain1, rec1 = registry.execute_with_metrics(session, q1_sql)
    begin
      runner.assert_eq(rec1.state, "completed", "q1 completed")
      runner.assert_eq(rec1.output_rows, 3_i64, "q1 output rows")
      runner.assert(explain1.includes?("HashAggregateExec"), "EXPLAIN ANALYZE includes HashAggregateExec")
      runner.assert(explain1.includes?("FilterExec"), "EXPLAIN ANALYZE includes FilterExec")
      usage_meter.record_query("analytics-prod", queried_bytes: rec1.peak_memory_bytes, count: 1_i64)
    ensure
      q1_batches.each(&.release)
    end

    q2_sql = "SELECT table_name, column_count FROM system.tables ORDER BY table_name"
    q2_batches, _, rec2 = registry.execute_with_metrics(session, q2_sql)
    begin
      runner.assert_eq(rec2.state, "completed", "q2 completed")
      runner.assert(rec2.output_rows >= 4_i64, "system.tables exposes sales + system.* tables")
      usage_meter.record_query("analytics-prod", queried_bytes: rec2.peak_memory_bytes, count: 1_i64)
    ensure
      q2_batches.each(&.release)
    end

    q3_sql = "SELECT operator_name, output_rows FROM system.metrics WHERE query_id = '#{rec1.query_id}'"
    q3_batches, _, rec3 = registry.execute_with_metrics(session, q3_sql)
    begin
      runner.assert_eq(rec3.state, "completed", "q3 completed")
      runner.assert(rec3.output_rows >= 4_i64, "system.metrics returned per-operator snapshots")
      usage_meter.record_query("analytics-prod", queried_bytes: rec3.peak_memory_bytes, count: 1_i64)
    ensure
      q3_batches.each(&.release)
    end

    combined_prom = usage_meter.to_prometheus + export_execution_metrics_prometheus(registry)
    code, out_s, err_s = run_promtool(cli, next_cname.call, ["check", "metrics", "--extended"], combined_prom)
    runner.assert_eq(code, 0, "Combined UsageMeter + ExecutionMetrics + Histogram failed promtool (stdout=#{out_s}, stderr=#{err_s})")
    runner.assert(out_s.includes?("querious_operator_output_rows_total"), "operator rows counter checked")
    runner.assert(out_s.includes?("querious_operator_peak_memory_bytes"), "operator memory gauge checked")
    runner.assert(out_s.includes?("querious_query_duration_seconds"), "query duration histogram checked")
  end

  # 3. Negative checks: prove promtool catches syntax errors, lint errors, and broken histograms
  runner.section("3. Negative validation: promtool rejects malformed syntax, lint violations & bad histograms") do
    # 3a. Syntax error (unclosed label quote + non-numeric value)
    bad_syntax = "# HELP querious_broken_total Broken metric line.\n" \
                 "# TYPE querious_broken_total counter\n" \
                 "querious_broken_total{tenant=\"unclosed} not_a_number\n"
    code_syn, _, err_syn = run_promtool(cli, next_cname.call, ["check", "metrics"], bad_syntax)
    runner.assert(code_syn != 0, "promtool must reject malformed metric syntax (got exit=#{code_syn})")
    runner.assert(!err_syn.strip.empty?, "promtool reported syntax error on stderr")

    # 3b. Lint violation (counter missing `_total` suffix -> exit code 3)
    bad_lint = "# HELP querious_missing_suffix Counter without _total suffix.\n" \
               "# TYPE querious_missing_suffix counter\n" \
               "querious_missing_suffix{tenant=\"acme\"} 42\n"
    code_lint, _, err_lint = run_promtool(cli, next_cname.call, ["check", "metrics"], bad_lint)
    runner.assert_eq(code_lint, 3, "promtool must exit 3 on lint violation (got exit=#{code_lint}, stderr=#{err_lint})")
    runner.assert(err_lint.includes?("_total"), "promtool lint stderr mentions _total: #{err_lint}")

    # 3c. Broken histogram (invalid non-numeric `le` bucket bound)
    bad_hist = "# HELP querious_bad_latency_seconds Invalid histogram bucket bound.\n" \
               "# TYPE querious_bad_latency_seconds histogram\n" \
               "querious_bad_latency_seconds_bucket{le=\"not_a_number\"} 2\n" \
               "querious_bad_latency_seconds_bucket{le=\"+Inf\"} 2\n" \
               "querious_bad_latency_seconds_sum 0.05\n" \
               "querious_bad_latency_seconds_count 2\n"
    code_hist, _, err_hist = run_promtool(cli, next_cname.call, ["check", "metrics"], bad_hist)
    runner.assert(code_hist != 0, "promtool must reject histogram with non-numeric le label (got exit=#{code_hist}, stderr=#{err_hist})")
    runner.assert(err_hist.includes?("le"), "promtool histogram stderr mentions le label: #{err_hist}")
  end

  # 4. RulesEngine evaluation + Prometheus `promtool check rules` validation
  runner.section("4. RulesEngine (RecordingRule + AlertRule + Silence) & promtool check rules") do
    notifications = [] of Querious::Rules::AlertFinding
    engine = Querious::Rules::RulesEngine.new(session)
    rules_engine = engine
    engine.on_finding { |f| notifications << f }

    rec_rule = Querious::Rules::RecordingRule.new(
      name: "querious:region_revenue:sum",
      sql: "SELECT region, SUM(amount * qty) AS total_revenue FROM sales GROUP BY region",
      target_table: "region_revenue_mat",
      interval: 30.seconds,
    )
    engine.add_recording_rule(rec_rule)
    appended = engine.evaluate_recording_rule(rec_rule, Time.utc)
    runner.assert_eq(appended, 4_i64, "RecordingRule materialized 4 regional rows")

    alert_rule = Querious::Rules::AlertRule.new(
      name: "QueriousHighRegionalRevenue",
      sql: "SELECT region, total_revenue FROM region_revenue_mat",
      condition: Querious::Rules::AlertCondition.threshold("total_revenue", Querious::Rules::ComparisonOp::GreaterThan, 250.0),
      interval: 30.seconds,
      for_duration: 30.seconds,
      severity: "warning",
      labels: {"team" => "observability"},
      annotations: {"summary" => "Regional revenue exceeded threshold"},
      group_by_columns: ["region"],
    )
    engine.add_alert_rule(alert_rule)

    t0 = Time.utc(2026, 12, 20, 0, 0, 0)
    pending_findings = engine.evaluate_alert_rule(alert_rule, t0)
    runner.assert_eq(pending_findings.size, 1, "1 region (east=320) exceeds 250.0")
    runner.assert_eq(pending_findings[0].state, Querious::Rules::AlertState::Pending, "transitions to Pending before for_duration")
    runner.assert_eq(notifications.size, 0, "Pending alert must not notify yet")

    firing_findings = engine.evaluate_alert_rule(alert_rule, t0 + 35.seconds)
    runner.assert_eq(firing_findings.size, 1, "east still exceeds threshold")
    runner.assert_eq(firing_findings[0].state, Querious::Rules::AlertState::Firing, "transitions to Firing after for_duration")
    runner.assert_eq(notifications.size, 1, "Firing transition dispatched once")

    # Verify active Silence suppresses notifications
    silence = Querious::Rules::Silence.new(
      id: "sil-east",
      matchers: [Querious::Rules::LabelMatcher.new("region", "east")],
      starts_at: t0,
      ends_at: t0 + 2.hours,
      comment: "maintenance",
    )
    engine.add_silence(silence)
    silenced_findings = engine.evaluate_alert_rule(alert_rule, t0 + 65.seconds)
    runner.assert_eq(silenced_findings[0].silenced?, true, "active silence marks finding silenced")
    runner.assert_eq(notifications.size, 1, "silenced alert does not emit extra notification")

    # Render Prometheus rule file from RulesEngine metadata & validate with official `promtool check rules`
    valid_rules_yaml = String.build do |io|
      io << "groups:\n"
      io << "  - name: querious_engine_rules\n"
      io << "    interval: #{format_prom_duration(rec_rule.interval)}\n"
      io << "    rules:\n"
      io << "      - record: #{rec_rule.name}\n"
      io << "        expr: sum by (tenant) (rate(querious_tenant_queries_total[5m]))\n"
      io << "      - alert: #{alert_rule.name}\n"
      io << "        expr: querious_tenant_stored_cold_bytes > 250\n"
      io << "        for: #{format_prom_duration(alert_rule.for_duration)}\n"
      io << "        labels:\n"
      io << "          severity: #{alert_rule.severity}\n"
      alert_rule.labels.each do |k, v|
        io << "          #{k}: #{v}\n"
      end
      io << "        annotations:\n"
      alert_rule.annotations.each do |k, v|
        io << "          #{k}: #{v.inspect}\n"
      end
    end

    code_ok, out_ok, err_ok = run_promtool(cli, next_cname.call, ["check", "rules", "/dev/stdin"], valid_rules_yaml)
    runner.assert_eq(code_ok, 0, "Valid rules YAML failed promtool check rules (stdout=#{out_ok}, stderr=#{err_ok})")
    runner.assert(out_ok.includes?("SUCCESS: 2 rules found"), "promtool validated 2 rules: #{out_ok}")

    # Negative check: broken PromQL expression must fail `promtool check rules`
    bad_rules_yaml = <<-YAML
      groups:
        - name: broken_rules
          rules:
            - alert: BrokenPromQL
              expr: sum(rate(querious_tenant_queries_total[5m)
    YAML
    code_bad, out_bad, err_bad = run_promtool(cli, next_cname.call, ["check", "rules", "/dev/stdin"], bad_rules_yaml)
    runner.assert(code_bad != 0, "promtool check rules must reject broken PromQL (stdout=#{out_bad}, stderr=#{err_bad})")
  end

  # 5. Clean teardown & zero off-GC memory leaks
  runner.section("5. Clean teardown (pool.used_bytes == 0 & rules engine release)") do
    rules_engine.try(&.close)
    rules_engine = nil
    sales_tbl.try(&.release)
    sales_tbl = nil
    runner.assert_eq(pool.used_bytes, 0_i64, "MemoryPool leaked bytes after all metrics & rules operations")
  end
ensure
  rules_engine.try(&.close)
  sales_tbl.try(&.release)
end

puts "=== Summary: #{runner.passed} passed, #{runner.failed} failed ==="
unless runner.failures.empty?
  runner.failures.each { |f| puts "  FAIL: #{f}" }
end
exit(runner.failed == 0 ? 0 : 1)
