# colonnade-metrics

Per-operator execution instrumentation, `EXPLAIN ANALYZE`, virtual `system.*` introspection tables, multi-tenant security primitives, and continuous alerting/recording rules for Colonnade—combining Apache DataFusion's `ExecutionPlanMetricsSet` / `EXPLAIN ANALYZE` with production observability and governance building blocks.

Built on [`colonnade-cr/engine`](https://github.com/colonnade-cr/engine).

## Features

- **Lock-free operator metrics & `EXPLAIN ANALYZE` (`OperatorMetrics`, `InstrumentedExec`, `QueryRegistry`):** Wraps physical plans to measure output rows, batches, elapsed compute time, watermarks, and peak off-GC memory usage, formatting `EXPLAIN ANALYZE` trees via `Session#explain_analyze` and `QueryRegistry#execute_with_metrics`.
- **Virtual `system.*` catalog (`SystemSchemaProvider`, `SystemCatalogProvider`):** `Session#register_system_schema` exposes live `system.tables`, `system.queries`, and `system.metrics` SQL tables backed by `QueryRegistry`.
- **Multi-tenant authentication & TLS (`TenantContext`, `Role`, `AuthProvider`, `JwksProvider`, `ReloadableTlsContext`, `ReloadableTlsServer`):** Supports constant-time static and SHA-256 hashed API keys, `HS256` / `RS256` / `ES256` JWT verification with auto-refreshing OIDC/JWKS endpoints, strict tenant-header RBAC, and zero-downtime TLS certificate hot-reload.
- **Quotas, metering, control plane & audit logging (`QuotaEnforcer`, `UsageMeter`, `ControlPlaneStore`, `AuditLog`):** Token-bucket ingest rate limits, active series cardinality caps, query concurrency/memory/scan budgets, Prometheus/JSON usage metering, optimistic CAS tenant & API key lifecycle management, and tamper-evident SHA-256 hash-chained JSONL audit logs.
- **Continuous alerting & recording rules (`Colonnade::Rules::RulesEngine`):** Evaluates periodic `RecordingRule`s into `MaterializedTargetTable`s and `AlertRule`s through a `Pending -> Firing -> Resolved` state machine with `Silence` suppression and `WebhookAlertSink` / `CallbackAlertSink` dispatch.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  colonnade-metrics:
    github: colonnade-cr/metrics
    branch: main
```

**Native prerequisites:** `libssl-dev` (for OpenSSL TLS, SHA-256, and RSA/ECDSA JWKS signature verification).

## Quick Example

```crystal
require "colonnade-metrics"

session = Colonnade::Session.new
registry = session.register_system_schema

batches, tree, record = registry.execute_with_metrics(
  session,
  "SELECT table_name FROM system.tables ORDER BY table_name",
)
puts tree
puts "Query #{record.query_id} returned #{record.output_rows} row(s)"
batches.each(&.release)
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```

## License

MIT
