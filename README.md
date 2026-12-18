# querious-metrics

Per-operator execution instrumentation, `EXPLAIN ANALYZE`, virtual `system.*` introspection tables, multi-tenant security primitives, and alerting rules for Querious—combining Apache DataFusion's `ExecutionPlanMetricsSet` / `EXPLAIN ANALYZE` with production observability and governance building blocks.

## Features

- **Lock-free operator metrics & `EXPLAIN ANALYZE`:** `OperatorMetrics` and `InstrumentedExec` wrap physical plans to measure rows, batches, bytes, elapsed compute time, and output formatted `EXPLAIN ANALYZE` trees via `Session#explain_analyze`.
- **Virtual `system.*` catalog:** `Session#register_system_schema` exposes live `system.tables`, `system.queries`, and `system.metrics` SQL tables backed by `QueryRegistry`.
- **Multi-tenant authentication & authorization:** `TenantContext`, `AuthProvider` (API key / JWT / JWKS verification via `JwksClient`), and `ReloadableTlsContext` for zero-downtime certificate rotation.
- **Quotas, metering & audit logging:** `QuotaEnforcer`, `UsageMeter`, structured `AuditLog`, `StructuredLogger`, and `ControlPlane` hooks.
- **Streaming rules engine:** `Querious::Rules` evaluates threshold and alerting rules over query metrics and telemetry streams.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  querious-metrics:
    github: querious-cr/metrics
    branch: main
```

**Native prerequisites:** `libssl-dev` (for TLS, SHA-256, and JWKS signature verification).

## Quick Example

```crystal
require "querious-metrics"

session = Querious::Session.new
session.register_system_schema

batches, tree = session.explain_analyze("SELECT table_name FROM system.tables")
puts tree
batches.each(&.release)
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
