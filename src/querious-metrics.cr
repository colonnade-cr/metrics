require "querious-engine"
require "./querious/metrics/execution_metrics"
require "./querious/metrics/system_catalog"
require "./querious/security/tenant_context"
require "./querious/security/jwks"
require "./querious/security/auth_provider"
require "./querious/security/quota"
require "./querious/security/usage_meter"
require "./querious/security/audit_log"
require "./querious/security/control_plane"
require "./querious/security/reloadable_tls"
require "./querious/observability/structured_logger"
require "./querious/rules/rules_engine"

module Querious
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
    def explain_analyze(sql : String) : {Array(Columnar::RecordBatch), String}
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
