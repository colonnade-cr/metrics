require "colonnade-engine"
require "./colonnade/metrics/execution_metrics"
require "./colonnade/metrics/system_catalog"
require "./colonnade/security/tenant_context"
require "./colonnade/security/jwks"
require "./colonnade/security/auth_provider"
require "./colonnade/security/quota"
require "./colonnade/security/usage_meter"
require "./colonnade/security/audit_log"
require "./colonnade/security/control_plane"
require "./colonnade/security/reloadable_tls"
require "./colonnade/rules/rules_engine"

module Colonnade
  # Per-operator execution metrics, `EXPLAIN ANALYZE` instrumentation,
  # `QueryRegistry`, and virtual `system.tables` / `system.queries` /
  # `system.metrics` introspection tables for Colonnade.
  #
  # ```
  # require "colonnade-metrics"
  #
  # session = Colonnade::Session.new
  # registry = session.register_system_schema
  #
  # batches, tree, record = registry.execute_with_metrics(
  #   session,
  #   "SELECT table_name FROM system.tables",
  # )
  # puts tree
  # batches.each(&.release)
  # ```
  module Metrics
  end

  # Multi-tenant authentication, RBAC, OIDC/JWKS JWT verification, token-bucket
  # quotas, usage metering, tamper-evident hash-chained audit logging, CAS
  # control-plane storage, and zero-downtime TLS certificate hot-reload.
  #
  # ```
  # auth = Colonnade::Security::AuthProvider.new
  # auth.add_api_key("secret-key", tenant_id: "acme", roles: [Colonnade::Security::Role::Query])
  # ctx = auth.authenticate_api_key("secret-key")
  # ```
  module Security
  end

  # Continuous SQL recording rules and threshold/row-count alerting engine with
  # `Pending -> Firing -> Resolved` hysteresis, silences, and webhook/callback sinks.
  #
  # ```
  # engine = Colonnade::Rules::RulesEngine.new(session)
  # engine.add_alert_rule(
  #   Colonnade::Rules::AlertRule.new(
  #     name: "high_errors",
  #     sql: "SELECT COUNT(*) AS errs FROM logs WHERE level = 'ERROR'",
  #     condition: Colonnade::Rules::AlertCondition.threshold("errs", Colonnade::Rules::ComparisonOp::GreaterThan, 10.0),
  #   )
  # )
  # engine.evaluate_all
  # engine.close
  # ```
  module Rules
  end

  class Session
    # Registers the virtual `system` schema (`system.tables`, `system.queries`,
    # `system.metrics`) backed by `registry`.
    def register_system_schema(
      registry : Metrics::QueryRegistry = Metrics::QueryRegistry.new,
    ) : Metrics::QueryRegistry
      Metrics.register_system_schema(self, registry)
    end

    # Executes `sql` with per-operator metrics instrumentation and returns the
    # materialized `RecordBatch`es alongside the formatted `EXPLAIN ANALYZE` tree.
    #
    # ```
    # session = Colonnade::Session.new
    # batches, tree = session.explain_analyze("SELECT 1 + 1 AS sum")
    # puts tree
    # batches.each(&.release)
    # ```
    def explain_analyze(sql : String) : {Array(Arrow::RecordBatch), String}
      phys = create_physical_plan(sql(sql))
      exec_plan = phys.output_partitions > 1 ? Physical::CoalescePartitionsExec.new(phys) : phys
      instrumented = Metrics::InstrumentedExec.wrap(exec_plan)
      ctx = TaskContext.new(@runtime_env)
      batches = instrumented.execute(0, ctx).collect_batches
      {batches, instrumented.explain_analyze}
    end

    # Hook called by SQL `EXPLAIN ANALYZE` in `SqlToRel`.
    def run_explain_analyze(phys : ExecutionPlan) : String?
      exec_plan = phys.output_partitions > 1 ? Physical::CoalescePartitionsExec.new(phys) : phys
      instrumented = Metrics::InstrumentedExec.wrap(exec_plan)
      ctx = TaskContext.new(@runtime_env)
      instrumented.execute(0, ctx).each_batch(&.release)
      instrumented.explain_analyze.strip
    end
  end
end
