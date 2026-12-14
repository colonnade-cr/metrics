require "./spec_helper"

# Helper plan that does not override `with_new_children` to verify graceful
# fallback in `InstrumentedExec.wrap`.
private class NonRewritableExec < Querious::ExecutionPlan
  getter child : Querious::ExecutionPlan

  def initialize(@child : Querious::ExecutionPlan)
  end

  def schema : Querious::Columnar::Schema
    @child.schema
  end

  def boundedness : Querious::Boundedness
    @child.boundedness
  end

  def children : Array(Querious::ExecutionPlan)
    [@child] of Querious::ExecutionPlan
  end

  def execute(partition : Int32, context : Querious::TaskContext) : Querious::RecordBatchStream
    @child.execute(partition, context)
  end

  def describe(io : IO, indent : Int32 = 0) : Nil
    write_line(io, indent, "NonRewritableExec")
    @child.describe(io, indent + 1)
  end
end

private def read_strings(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(String?)
  result = [] of String?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Utf8ViewArray)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

private def read_i64s(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(Int64?)
  result = [] of Int64?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Int64Array)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

private def read_i32s(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(Int32?)
  result = [] of Int32?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Int32Array)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

describe "Querious Query Execution Metrics & Virtual System Catalog" do
  sales_schema = Querious::Columnar::Schema.new([
    Querious::Columnar::Field.new("region", Querious::Columnar::DataType.utf8_view, nullable: false),
    Querious::Columnar::Field.new("amount", Querious::Columnar::DataType.float64, nullable: false),
    Querious::Columnar::Field.new("qty", Querious::Columnar::DataType.int64, nullable: false),
  ])

  it "formats MetricsSnapshot cleanly and tracks OperatorMetrics atomically" do
    m = Querious::Metrics::OperatorMetrics.new
    m.record_batch(250_i64)
    m.record_batch(250_i64)
    m.record_batch(250_i64)
    m.record_batch(250_i64)
    m.add_elapsed_compute_ns(1_240_000_i64)
    m.record_memory_bytes(32_i64 * 1024_i64)
    m.record_memory_bytes(64_i64 * 1024_i64)
    m.record_memory_bytes(16_i64 * 1024_i64)

    snap = m.snapshot("FilterExec", partition: 0)
    snap.operator_name.should eq("FilterExec")
    snap.output_rows.should eq(1000_i64)
    snap.output_batches.should eq(4_i64)
    snap.elapsed_compute_ns.should eq(1_240_000_i64)
    snap.peak_memory_bytes.should eq(65_536_i64)
    snap.to_s.should eq("rows=1000, batches=4, compute=1.24ms, peak_mem=64.0KiB")

    m.record_watermark(5_000_i64)
    m.add_backpressure_wait_ns(500_i64)
    snap2 = m.snapshot("FilterExec")
    snap2.watermarks_seen.should eq(1_i64)
    snap2.last_watermark_ns.should eq(5_000_i64)
    snap2.backpressure_wait_ns.should eq(500_i64)
    snap2.to_s.should contain("watermarks=1")
    snap2.to_s.should contain("backpressure=500ns")
  end

  it "instruments multi-operator SQL queries (Filter + Projection + Aggregate + Sort) with EXPLAIN ANALYZE and zero leaks" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      registry = Querious::Metrics::QueryRegistry.new

      b1 = Querious::Columnar::RecordBatch.new(sales_schema, [
        Querious::Columnar::Utf8ViewArray.from_values(["east", "west", "east"], pool: pool),
        Querious::Columnar::Float64Array.from_values([10.0, 100.0, 40.0], pool: pool),
        Querious::Columnar::Int64Array.from_values([2_i64, 1_i64, 3_i64], pool: pool),
      ] of Querious::Columnar::ColumnArray)
      b2 = Querious::Columnar::RecordBatch.new(sales_schema, [
        Querious::Columnar::Utf8ViewArray.from_values(["north", "west", "south"], pool: pool),
        Querious::Columnar::Float64Array.from_values([5.0, 50.0, 25.0], pool: pool),
        Querious::Columnar::Int64Array.from_values([1_i64, 2_i64, 2_i64], pool: pool),
      ] of Querious::Columnar::ColumnArray)

      tbl = session.register_batches("sales", sales_schema, [b1, b2])

      sql = <<-SQL
        SELECT
          region,
          SUM(amount * qty) AS revenue,
          COUNT(*) AS orders
        FROM sales
        WHERE amount >= 10.0
        GROUP BY region
        ORDER BY revenue DESC
      SQL

      batches, explain_analyze, rec = registry.execute_with_metrics(session, sql)

      begin
        rec.state.should eq("completed")
        rec.sql.should eq(sql)
        rec.output_rows.should eq(3_i64) # west (200), east (140), south (50); north filtered out
        rec.duration_ns.should be >= 0_i64
        rec.peak_memory_bytes.should be > 0_i64

        total_rows = batches.sum(0_i64) { |b| b.row_count.to_i64 }
        total_rows.should eq(3_i64)

        regions = batches.flat_map { |b| b["region"].as(Querious::Columnar::Utf8ViewArray).to_a }
        revenues = batches.flat_map { |b| b["revenue"].as(Querious::Columnar::Float64Array).to_a }
        regions.should eq(["west", "east", "south"])
        revenues.should eq([200.0, 140.0, 50.0])

        # Verify EXPLAIN ANALYZE output includes all expected operators with inline metrics
        explain_analyze.should contain("SortExec")
        explain_analyze.should contain("HashAggregateExec")
        explain_analyze.should contain("FilterExec")
        explain_analyze.should contain("MemorySourceExec")
        explain_analyze.should contain("rows=")
        explain_analyze.should contain("batches=")
        explain_analyze.should contain("compute=")
        explain_analyze.should contain("peak_mem=")

        # Verify per-operator snapshot counts
        snaps = registry.snapshots_for(rec.query_id)
        snaps.size.should be >= 4

        by_op = {} of String => Querious::Metrics::MetricsSnapshot
        snaps.each { |s| by_op[s.operator_name] = s }

        by_op["MemorySourceExec"].output_rows.should eq(6_i64)
        by_op["MemorySourceExec"].output_batches.should eq(2_i64)
        by_op["MemorySourceExec"].watermarks_seen.should eq(1_i64)
        by_op["FilterExec"].output_rows.should eq(5_i64)
        by_op["HashAggregateExec"].output_rows.should eq(3_i64)
        by_op["SortExec"].output_rows.should eq(3_i64)
        snaps.each do |s|
          s.elapsed_compute_ns.should be >= 0_i64
        end
      ensure
        batches.each(&.release)
        tbl.release
      end
    end
  end

  it "exposes live virtual system.tables, system.queries, and system.metrics queryable via SQL with zero leaks" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      registry = Querious::Metrics.register_system_schema(session)

      # Query empty system.queries and system.metrics first (must leak 0 bytes)
      empty_q = session.collect(session.sql("SELECT query_id, sql FROM system.queries"))
      empty_q.should be_empty
      empty_q.each(&.release)

      empty_m = session.collect(session.sql("SELECT operator_name, output_rows FROM system.metrics"))
      empty_m.should be_empty
      empty_m.each(&.release)

      # Register user tables in default and custom schemas
      session.register_schema("analytics")
      users_schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
        Querious::Columnar::Field.new("name", Querious::Columnar::DataType.utf8_view, nullable: false),
      ])
      u_batch = Querious::Columnar::RecordBatch.new(users_schema, [
        Querious::Columnar::Int64Array.from_values([1_i64, 2_i64, 3_i64], pool: pool),
        Querious::Columnar::Utf8ViewArray.from_values(["alice", "bob", "carol"], pool: pool),
      ] of Querious::Columnar::ColumnArray)
      u_tbl = session.register_batches("users", users_schema, [u_batch])

      s_batch = Querious::Columnar::RecordBatch.new(sales_schema, [
        Querious::Columnar::Utf8ViewArray.from_values(["east", "west"], pool: pool),
        Querious::Columnar::Float64Array.from_values([10.0, 20.0], pool: pool),
        Querious::Columnar::Int64Array.from_values([1_i64, 2_i64], pool: pool),
      ] of Querious::Columnar::ColumnArray)
      s_tbl = session.register_batches("analytics.sales", sales_schema, [s_batch])

      begin
        # 1. Query system.tables with projection + ORDER BY
        tables_batches = session.collect(
          session.sql("SELECT table_name, column_count FROM system.tables ORDER BY table_name")
        )
        begin
          t_names = tables_batches.flat_map { |b| b["table_name"].as(Querious::Columnar::Utf8ViewArray).to_a }
          c_counts = tables_batches.flat_map { |b| b["column_count"].as(Querious::Columnar::Int32Array).to_a }

          t_names.should eq(["metrics", "queries", "sales", "tables", "users"])
          c_counts.should eq([6, 6, 3, 5, 2])
        ensure
          tables_batches.each(&.release)
        end

        # Verify full schema columns of system.tables with WHERE filter
        filtered_tables = session.collect(
          session.sql("SELECT catalog_name, schema_name, table_name, boundedness FROM system.tables WHERE schema_name = 'analytics'")
        )
        begin
          filtered_tables.size.should eq(1)
          fb = filtered_tables[0]
          fb["catalog_name"].as(Querious::Columnar::Utf8ViewArray).to_a.should eq(["querious"])
          fb["schema_name"].as(Querious::Columnar::Utf8ViewArray).to_a.should eq(["analytics"])
          fb["table_name"].as(Querious::Columnar::Utf8ViewArray).to_a.should eq(["sales"])
          fb["boundedness"].as(Querious::Columnar::Utf8ViewArray).to_a.should eq(["Bounded"])
        ensure
          filtered_tables.each(&.release)
        end

        # 2. Run two instrumented queries so system.queries & system.metrics populate live
        q1_sql = "SELECT name FROM users WHERE id >= 2 ORDER BY name"
        q1_batches, _, q1_rec = registry.execute_with_metrics(session, q1_sql)
        q1_batches.each(&.release)

        q2_sql = "SELECT region, SUM(amount) AS total FROM analytics.sales GROUP BY region"
        q2_batches, _, q2_rec = registry.execute_with_metrics(session, q2_sql)
        q2_batches.each(&.release)

        # 3. Query system.queries via SQL
        queries_batches = session.collect(
          session.sql("SELECT sql, output_rows FROM system.queries")
        )
        begin
          sqls = queries_batches.flat_map { |b| b["sql"].as(Querious::Columnar::Utf8ViewArray).to_a }
          rows = queries_batches.flat_map { |b| b["output_rows"].as(Querious::Columnar::Int64Array).to_a }
          sqls.should eq([q1_sql, q2_sql])
          rows.should eq([2_i64, 2_i64])
        ensure
          queries_batches.each(&.release)
        end

        # 4. Query system.metrics via SQL (full and filtered by query_id)
        all_metrics_batches = session.collect(
          session.sql("SELECT operator_name, output_rows FROM system.metrics")
        )
        begin
          all_ops = read_strings(all_metrics_batches, "operator_name")
          all_ops.should contain("MemorySourceExec")
          all_ops.should contain("FilterExec")
          all_ops.should contain("HashAggregateExec")
          all_ops.should contain("SortExec")
        ensure
          all_metrics_batches.each(&.release)
        end

        metrics_batches = session.collect(
          session.sql("SELECT operator_name, output_rows FROM system.metrics WHERE query_id = '#{q1_rec.query_id}'")
        )
        begin
          ops = read_strings(metrics_batches, "operator_name")
          op_rows = read_i64s(metrics_batches, "output_rows")

          ops.should contain("MemorySourceExec")
          ops.should contain("FilterExec")
          ops.should contain("SortExec")

          pairs = ops.zip(op_rows).to_h
          pairs["MemorySourceExec"].should eq(3_i64)
          pairs["FilterExec"].should eq(2_i64)
          pairs["SortExec"].should eq(2_i64)
        ensure
          metrics_batches.each(&.release)
        end

        # Verify SystemCatalogProvider exposes the system schema directly
        sys_cat = Querious::Metrics::SystemCatalogProvider.new(session, registry)
        sys_cat.schema_names.should eq(["system"])
        sys_schema = sys_cat.schema?("system").not_nil!
        sys_schema.table_names.sort.should eq(["metrics", "queries", "tables"])
        q2_rec.state.should eq("completed")
      ensure
        u_tbl.release
        s_tbl.release
      end
    end
  end

  it "handles non-rewritable ExecutionPlans gracefully and enforces QueryRegistry ring buffer bounds" do
    with_checked_pool do |pool|
      empty = Querious::Physical::EmptyExec.new(sales_schema)
      non_rewritable = NonRewritableExec.new(empty)

      wrapped = Querious::Metrics::InstrumentedExec.wrap(non_rewritable)
      wrapped.operator_name.should eq("NonRewritableExec")

      ctx = Querious::TaskContext.new(Querious::RuntimeEnv.new(memory_pool: pool))
      batches = wrapped.execute(0, ctx).collect_batches
      batches.should be_empty

      explain = wrapped.explain_analyze
      explain.should contain("NonRewritableExec")
      explain.should contain("EmptyExec")
      wrapped.metrics.watermarks_seen.should eq(1_i64)

      # Ring-buffer capacity eviction
      ring = Querious::Metrics::QueryRegistry.new(max_entries: 2)
      3.times do |i|
        ring.record(Querious::Metrics::QueryRecord.new(
          query_id: "q-#{i + 1}",
          sql: "SELECT #{i + 1}",
          state: "completed",
          started_at_ns: 0_i64,
          duration_ns: 10_i64,
          output_rows: 1_i64,
          peak_memory_bytes: 64_i64,
          plan_summary: "",
        ))
      end
      ring.size.should eq(2)
      ring.queries.map(&.query_id).should eq(["q-2", "q-3"])
    end
  end
end
