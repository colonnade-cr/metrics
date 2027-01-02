require "deque"
require "sync"
require "queryflow-engine"

module QueryFlow
  # Per-operator execution metrics, `EXPLAIN ANALYZE` instrumentation, and `QueryRegistry`.
  module Metrics
    # Formats a nanosecond duration into a concise human-readable string
    # (e.g., `420ns`, `12.50us`, `1.24ms`, `2.35s`).
    def self.format_duration(ns : Int64) : String
      if ns < 1_000_i64
        "#{ns}ns"
      elsif ns < 1_000_000_i64
        sprintf("%.2fus", ns / 1_000.0)
      elsif ns < 1_000_000_000_i64
        sprintf("%.2fms", ns / 1_000_000.0)
      else
        sprintf("%.2fs", ns / 1_000_000_000.0)
      end
    end

    # Formats a byte count into a concise IEC binary unit string
    # (e.g., `512B`, `64.0KiB`, `12.5MiB`, `1.2GiB`).
    def self.format_bytes(bytes : Int64) : String
      if bytes < 1024_i64
        "#{bytes}B"
      elsif bytes < 1024_i64 * 1024_i64
        sprintf("%.1fKiB", bytes / 1024.0)
      elsif bytes < 1024_i64 * 1024_i64 * 1024_i64
        sprintf("%.1fMiB", bytes / (1024.0 * 1024.0))
      else
        sprintf("%.1fGiB", bytes / (1024.0 * 1024.0 * 1024.0))
      end
    end

    # Computes exact elapsed nanoseconds since monotonic instant `start`.
    @[AlwaysInline]
    def self.elapsed_ns(start : Time::Instant) : Int64
      span = start.elapsed
      ns = span.to_i.to_i64 * 1_000_000_000_i64 + span.nanoseconds.to_i64
      ns < 0_i64 ? 0_i64 : ns
    end

    # Point-in-time immutable snapshot of an operator's runtime metrics.
    #
    # ```
    # metrics = QueryFlow::Metrics::OperatorMetrics.new
    # metrics.record_batch(128_i64)
    # snap = metrics.snapshot("FilterExec", partition: 0)
    # puts snap # => "rows=128, batches=1, compute=0ns, peak_mem=0B"
    # ```
    struct MetricsSnapshot
      # Short operator class name (for example, `"FilterExec"`).
      getter operator_name : String
      # Zero-based execution partition index.
      getter partition : Int32
      # Total number of rows emitted by this operator.
      getter output_rows : Int64
      # Total number of `Arrow::RecordBatch`es emitted by this operator.
      getter output_batches : Int64
      # Cumulative compute time spent inside `next_message` in nanoseconds.
      getter elapsed_compute_ns : Int64
      # Peak observed off-GC memory pool usage in bytes during execution.
      getter peak_memory_bytes : Int64
      # Total number of `Watermark` messages observed.
      getter watermarks_seen : Int64
      # Timestamp in nanoseconds of the most recently observed `Watermark`.
      getter last_watermark_ns : Int64
      # Cumulative time spent waiting on downstream backpressure in nanoseconds.
      getter backpressure_wait_ns : Int64

      # Creates a `MetricsSnapshot` for `operator_name` with the given counter values.
      def initialize(
        @operator_name : String,
        @partition : Int32 = 0,
        @output_rows : Int64 = 0_i64,
        @output_batches : Int64 = 0_i64,
        @elapsed_compute_ns : Int64 = 0_i64,
        @peak_memory_bytes : Int64 = 0_i64,
        @watermarks_seen : Int64 = 0_i64,
        @last_watermark_ns : Int64 = 0_i64,
        @backpressure_wait_ns : Int64 = 0_i64,
      )
      end

      # Formats the snapshot metrics as a compact key-value summary onto `io`.
      def to_s(io : IO) : Nil
        io << "rows=" << @output_rows
        io << ", batches=" << @output_batches
        io << ", compute=" << Metrics.format_duration(@elapsed_compute_ns)
        io << ", peak_mem=" << Metrics.format_bytes(@peak_memory_bytes)
        if @watermarks_seen > 0
          io << ", watermarks=" << @watermarks_seen
        end
        if @backpressure_wait_ns > 0
          io << ", backpressure=" << Metrics.format_duration(@backpressure_wait_ns)
        end
      end
    end

    # Thread-safe atomic runtime telemetry counters for a physical operator.
    #
    # ```
    # metrics = QueryFlow::Metrics::OperatorMetrics.new
    # metrics.record_batch(500_i64)
    # metrics.add_elapsed_compute_ns(250_000_i64)
    # snap = metrics.snapshot("ProjectionExec")
    # snap.output_rows # => 500
    # ```
    class OperatorMetrics
      @output_rows = Atomic(Int64).new(0_i64)
      @output_batches = Atomic(Int64).new(0_i64)
      @elapsed_compute_ns = Atomic(Int64).new(0_i64)
      @peak_memory_bytes = Atomic(Int64).new(0_i64)
      @watermarks_seen = Atomic(Int64).new(0_i64)
      @last_watermark_ns = Atomic(Int64).new(0_i64)
      @backpressure_wait_ns = Atomic(Int64).new(0_i64)

      # Returns the total number of output rows recorded.
      def output_rows : Int64
        @output_rows.get
      end

      # Returns the total number of output batches recorded.
      def output_batches : Int64
        @output_batches.get
      end

      # Returns the cumulative compute duration in nanoseconds.
      def elapsed_compute_ns : Int64
        @elapsed_compute_ns.get
      end

      # Returns the peak recorded memory usage in bytes.
      def peak_memory_bytes : Int64
        @peak_memory_bytes.get
      end

      # Returns the total number of watermarks observed.
      def watermarks_seen : Int64
        @watermarks_seen.get
      end

      # Returns the timestamp in nanoseconds of the most recently recorded watermark.
      def last_watermark_ns : Int64
        @last_watermark_ns.get
      end

      # Returns the cumulative backpressure wait time in nanoseconds.
      def backpressure_wait_ns : Int64
        @backpressure_wait_ns.get
      end

      # Records an emitted batch containing `rows` rows.
      @[AlwaysInline]
      def record_batch(rows : Int64) : Nil
        @output_rows.add(rows) if rows > 0
        @output_batches.add(1_i64)
      end

      # Adds `ns` nanoseconds to the cumulative compute duration counter.
      @[AlwaysInline]
      def add_elapsed_compute_ns(ns : Int64) : Nil
        @elapsed_compute_ns.add(ns) if ns > 0
      end

      # Atomically updates the high-water mark for peak memory usage if `bytes`
      # exceeds the current peak.
      def record_memory_bytes(bytes : Int64) : Nil
        return if bytes <= 0
        loop do
          current = @peak_memory_bytes.get
          break if bytes <= current
          _, swapped = @peak_memory_bytes.compare_and_set(current, bytes)
          break if swapped
        end
      end

      # Records an observed watermark with `timestamp_ns`.
      @[AlwaysInline]
      def record_watermark(timestamp_ns : Int64) : Nil
        @watermarks_seen.add(1_i64)
        @last_watermark_ns.set(timestamp_ns)
      end

      # Adds `ns` nanoseconds to the cumulative backpressure wait counter.
      @[AlwaysInline]
      def add_backpressure_wait_ns(ns : Int64) : Nil
        @backpressure_wait_ns.add(ns) if ns > 0
      end

      # Captures an immutable `MetricsSnapshot` of all current counters.
      def snapshot(operator_name : String, partition : Int32 = 0) : MetricsSnapshot
        MetricsSnapshot.new(
          operator_name: operator_name,
          partition: partition,
          output_rows: @output_rows.get,
          output_batches: @output_batches.get,
          elapsed_compute_ns: @elapsed_compute_ns.get,
          peak_memory_bytes: @peak_memory_bytes.get,
          watermarks_seen: @watermarks_seen.get,
          last_watermark_ns: @last_watermark_ns.get,
          backpressure_wait_ns: @backpressure_wait_ns.get,
        )
      end

      # Resets all atomic counters back to zero.
      def reset : Nil
        @output_rows.set(0_i64)
        @output_batches.set(0_i64)
        @elapsed_compute_ns.set(0_i64)
        @peak_memory_bytes.set(0_i64)
        @watermarks_seen.set(0_i64)
        @last_watermark_ns.set(0_i64)
        @backpressure_wait_ns.set(0_i64)
      end
    end

    # Wraps any `RecordBatchStream`, measuring per-pull compute time,
    # emitted rows/batches, watermarks, and sampled off-GC memory pool usage.
    class InstrumentedStream < RecordBatchStream
      # Underlying `RecordBatchStream` being measured.
      getter inner : RecordBatchStream
      # Atomic `OperatorMetrics` updated on every `#next_message` pull.
      getter metrics : OperatorMetrics

      @pool : Arrow::MemoryPool

      # Creates an `InstrumentedStream` wrapping `inner` and recording telemetry
      # into `metrics` while sampling memory usage from `pool`.
      def initialize(
        @inner : RecordBatchStream,
        @metrics : OperatorMetrics,
        @pool : Arrow::MemoryPool,
      )
      end

      # Returns the output `Arrow::Schema` of the wrapped stream.
      def schema : Arrow::Schema
        @inner.schema
      end

      # Pulls the next `StreamMessage` from `#inner`, recording emitted rows,
      # batches, watermarks, elapsed compute time, and peak memory usage.
      def next_message : StreamMessage
        t0 = Time.instant
        begin
          msg = @inner.next_message
          case msg
          when Arrow::RecordBatch
            @metrics.record_batch(msg.row_count.to_i64)
          when Watermark
            @metrics.record_watermark(msg.timestamp)
          end
          msg
        ensure
          @metrics.add_elapsed_compute_ns(Metrics.elapsed_ns(t0))
          @metrics.record_memory_bytes(@pool.used_bytes)
        end
      end

      # Closes the underlying stream.
      def close : Nil
        @inner.close
      end
    end

    # Transparent `ExecutionPlan` wrapper that instruments every node in a
    # physical plan tree without mutating the original operator instances.
    #
    # ```
    # phys = session.create_physical_plan(session.sql("SELECT 1 AS x"))
    # instrumented = QueryFlow::Metrics::InstrumentedExec.wrap(phys)
    # batches = instrumented.execute(0, QueryFlow::TaskContext.new(session.runtime_env)).collect_batches
    # puts instrumented.explain_analyze
    # batches.each(&.release)
    # ```
    class InstrumentedExec < ExecutionPlan
      # Underlying `ExecutionPlan` operator being instrumented.
      getter inner : ExecutionPlan
      # Atomic `OperatorMetrics` collecting telemetry for `#inner`.
      getter metrics : OperatorMetrics

      # Creates an `InstrumentedExec` wrapping `inner` with the given `metrics` collector.
      def initialize(
        @inner : ExecutionPlan,
        @metrics : OperatorMetrics = OperatorMetrics.new,
      )
      end

      # Recursively wraps `plan` and all of its children in `InstrumentedExec`
      # nodes via `ExecutionPlan#with_new_children`. If an operator does not
      # support `with_new_children`, falls back cleanly to wrapping at that node.
      def self.wrap(plan : ExecutionPlan) : InstrumentedExec
        return plan if plan.is_a?(InstrumentedExec)

        orig_children = plan.children
        rewritten = if orig_children.empty?
                      plan
                    else
                      wrapped_children = Array(ExecutionPlan).new(orig_children.size)
                      orig_children.each do |child|
                        wrapped_children << wrap(child)
                      end
                      begin
                        plan.with_new_children(wrapped_children)
                      rescue UnsupportedError
                        plan
                      end
                    end

        new(rewritten)
      end

      # Returns the unqualified class name of the wrapped physical operator.
      def operator_name : String
        full = @inner.class.name
        if idx = full.rindex("::")
          full[(idx + 2)..]
        else
          full
        end
      end

      # Returns the output `Arrow::Schema` of the wrapped operator.
      def schema : Arrow::Schema
        @inner.schema
      end

      # Returns the `Boundedness` of the wrapped operator.
      def boundedness : Boundedness
        @inner.boundedness
      end

      # Returns the output `Partitioning` of the wrapped operator.
      def output_partitioning : Partitioning
        @inner.output_partitioning
      end

      # Returns the input `Distribution` requirements of the wrapped operator.
      def required_input_distribution : Array(Distribution)
        @inner.required_input_distribution
      end

      # Returns the output ordering expressions of the wrapped operator, if any.
      def output_ordering : Array(Physical::PhysicalSortExpr)?
        @inner.output_ordering
      end

      # Returns the child execution plans of the wrapped operator.
      def children : Array(ExecutionPlan)
        @inner.children
      end

      # Rebuilds this node with `children`, preserving the attached `#metrics` collector.
      def with_new_children(children : Array(ExecutionPlan)) : ExecutionPlan
        return self if children.empty? && @inner.children.empty?
        InstrumentedExec.new(@inner.with_new_children(children), @metrics)
      end

      # Executes `partition` on the wrapped operator and returns an `InstrumentedStream`.
      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        InstrumentedStream.new(@inner.execute(partition, context), @metrics, context.memory_pool)
      end

      # Captures a `MetricsSnapshot` of this operator for `partition`.
      def snapshot(partition : Int32 = 0) : MetricsSnapshot
        @metrics.snapshot(operator_name, partition)
      end

      # Writes the plain physical plan description of `#inner` to `io`.
      def describe(io : IO, indent : Int32 = 0) : Nil
        @inner.describe(io, indent)
      end

      # Renders the physical plan tree with live per-operator metrics inline.
      def describe_with_metrics(io : IO, indent : Int32 = 0) : Nil
        header = first_describe_line(@inner)
        snap = snapshot
        write_line(io, indent, "#{header} [#{snap}]")
        @inner.children.each do |child|
          if child.is_a?(InstrumentedExec)
            child.describe_with_metrics(io, indent + 1)
          else
            child.describe(io, indent + 1)
          end
        end
      end

      # Returns the full `EXPLAIN ANALYZE` tree string with inline metrics.
      def explain_analyze : String
        String.build { |io| describe_with_metrics(io, 0) }
      end

      # Flattens all instrumented operator snapshots in pre-order traversal.
      def collect_snapshots(result : Array(MetricsSnapshot) = [] of MetricsSnapshot) : Array(MetricsSnapshot)
        result << snapshot
        @inner.children.each do |child|
          if child.is_a?(InstrumentedExec)
            child.collect_snapshots(result)
          end
        end
        result
      end

      # Returns the first non-empty line of `plan.describe` for inline metrics formatting.
      private def first_describe_line(plan : ExecutionPlan) : String
        raw = String.build { |io| plan.describe(io, 0) }
        raw.each_line do |line|
          stripped = line.strip
          return stripped unless stripped.empty?
        end
        operator_name
      end
    end

    # Summary record of a query execution stored in `QueryRegistry`.
    struct QueryRecord
      # Unique query identifier assigned by `QueryRegistry` (for example, `"q-1"`).
      getter query_id : String
      # Original SQL text executed.
      getter sql : String
      # Terminal query state (`"completed"`, `"cancelled"`, or `"failed"`).
      getter state : String
      # Query start timestamp in nanoseconds since the Unix epoch.
      getter started_at_ns : Int64
      # End-to-end execution duration in nanoseconds.
      getter duration_ns : Int64
      # Total number of rows produced by the query.
      getter output_rows : Int64
      # Peak observed off-GC memory usage in bytes.
      getter peak_memory_bytes : Int64
      # Formatted `EXPLAIN ANALYZE` tree summary.
      getter plan_summary : String

      # Creates a `QueryRecord` summarizing a single query execution.
      def initialize(
        @query_id : String,
        @sql : String,
        @state : String,
        @started_at_ns : Int64,
        @duration_ns : Int64,
        @output_rows : Int64,
        @peak_memory_bytes : Int64,
        @plan_summary : String,
      )
      end
    end

    # Thread-safe bounded ring-buffer of executed queries and their per-operator
    # `MetricsSnapshot`s. Does not retain any off-GC `RecordBatch` handles.
    #
    # ```
    # session = QueryFlow::Session.new
    # registry = QueryFlow::Metrics::QueryRegistry.new(max_entries: 500)
    # batches, explain, record = registry.execute_with_metrics(session, "SELECT 1 AS n")
    # puts "#{record.query_id}: #{record.output_rows} rows"
    # batches.each(&.release)
    # ```
    class QueryRegistry
      # Ring-buffer entry pairing a `QueryRecord` with its per-operator `MetricsSnapshot`s.
      private struct Entry
        # Summary metadata for the executed query.
        getter record : QueryRecord
        # Flattened per-operator metrics snapshots captured for `#record`.
        getter snapshots : Array(MetricsSnapshot)

        # Creates a ring-buffer `Entry` holding `record` and its operator `snapshots`.
        def initialize(@record : QueryRecord, @snapshots : Array(MetricsSnapshot))
        end
      end

      # Maximum number of query records retained before oldest entries are evicted.
      getter max_entries : Int32

      @mutex = Sync::Mutex.new
      @entries : Deque(Entry)
      @next_id = Atomic(Int64).new(0_i64)

      # Creates a `QueryRegistry` retaining up to `max_entries` recent queries.
      # Raises `ArgumentError` if `max_entries < 1`.
      def initialize(@max_entries : Int32 = 1_000)
        raise ArgumentError.new("max_entries must be >= 1") if @max_entries < 1
        @entries = Deque(Entry).new(Math.min(@max_entries, 64))
      end

      # Appends `query_record` and its per-operator `snapshots` to the ring buffer,
      # evicting the oldest entry if at capacity.
      def record(
        query_record : QueryRecord,
        snapshots : Array(MetricsSnapshot) = [] of MetricsSnapshot,
      ) : Nil
        @mutex.synchronize do
          @entries.shift if @entries.size >= @max_entries
          @entries.push(Entry.new(query_record, snapshots.dup))
        end
      end

      # Returns all retained `QueryRecord`s in chronological order.
      def queries : Array(QueryRecord)
        @mutex.synchronize do
          @entries.map(&.record)
        end
      end

      # Returns `{query_id, snapshot}` pairs for every retained operator snapshot
      # across all queries in the registry.
      def all_snapshots : Array({String, MetricsSnapshot})
        @mutex.synchronize do
          out = [] of {String, MetricsSnapshot}
          @entries.each do |entry|
            qid = entry.record.query_id
            entry.snapshots.each do |snap|
              out << {qid, snap}
            end
          end
          out
        end
      end

      # Returns the operator `MetricsSnapshot`s recorded for `query_id`, or an
      # empty array if `query_id` is not present.
      def snapshots_for(query_id : String) : Array(MetricsSnapshot)
        @mutex.synchronize do
          @entries.each do |entry|
            return entry.snapshots.dup if entry.record.query_id == query_id
          end
          [] of MetricsSnapshot
        end
      end

      # Returns the current number of stored query entries.
      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      # Removes all recorded queries and snapshots from the registry.
      def clear : Nil
        @mutex.synchronize { @entries.clear }
      end

      # Scoped block form of `#execute_with_metrics`: executes `sql` against
      # `session` through a recursively instrumented physical plan, yields
      # `(batches, explain_analyze_text, query_record)` to the block, and
      # deterministically releases every batch when the block exits.
      #
      # ```
      # registry.execute_with_metrics(session, "SELECT 42 AS answer") do |batches, explain, rec|
      #   puts "#{rec.query_id} (#{rec.state}): #{batches.sum(&.row_count)} rows"
      #   puts explain
      # end
      # ```
      def execute_with_metrics(
        session : Session,
        sql : String,
        cancellation : CancellationToken = CancellationToken.new,
        & : Array(Arrow::RecordBatch), String, QueryRecord -> U
      ) : U forall U
        batches, tree, record = execute_with_metrics(session, sql, cancellation: cancellation)
        begin
          yield batches, tree, record
        ensure
          batches.each(&.release)
        end
      end

      # Executes `sql` against `session` through a recursively instrumented
      # physical plan, records the `QueryRecord` and operator snapshots in this
      # registry, and returns `{batches, explain_analyze_text, query_record}`.
      #
      # Caller owns the returned `RecordBatch`es and must `#release` them.
      #
      # ```
      # batches, explain, rec = registry.execute_with_metrics(session, "SELECT 42 AS answer")
      # puts "#{rec.query_id} (#{rec.state}) in #{QueryFlow::Metrics.format_duration(rec.duration_ns)}"
      # batches.each(&.release)
      # ```
      def execute_with_metrics(
        session : Session,
        sql : String,
        cancellation : CancellationToken = CancellationToken.new,
      ) : {Array(Arrow::RecordBatch), String, QueryRecord}
        seq = @next_id.add(1_i64) + 1_i64
        query_id = "q-#{seq}"
        started_at_ns = Time.utc.to_unix_ns.to_i64
        t0 = Time.instant

        instrumented : InstrumentedExec? = nil
        batches = [] of Arrow::RecordBatch

        begin
          logical = session.sql(sql)
          phys = session.create_physical_plan(logical)
          if phys.output_partitions > 1
            phys = Physical::CoalescePartitionsExec.new(phys)
          end

          inst = InstrumentedExec.wrap(phys)
          instrumented = inst

          ctx = TaskContext.new(session.runtime_env, cancellation)
          stream = inst.execute(0, ctx)
          stream.each_batch { |b| batches << b }

          duration_ns = Metrics.elapsed_ns(t0)
          output_rows = batches.sum(0_i64) { |b| b.row_count.to_i64 }
          snapshots = inst.collect_snapshots
          peak_mem = snapshots.max_of?(&.peak_memory_bytes) || session.memory_pool.used_bytes
          explain_text = inst.explain_analyze
          state = cancellation.cancelled? ? "cancelled" : "completed"

          rec = QueryRecord.new(
            query_id: query_id,
            sql: sql,
            state: state,
            started_at_ns: started_at_ns,
            duration_ns: duration_ns,
            output_rows: output_rows,
            peak_memory_bytes: peak_mem,
            plan_summary: explain_text,
          )
          record(rec, snapshots)
          {batches, explain_text, rec}
        rescue ex
          batches.each(&.release)
          batches.clear

          duration_ns = Metrics.elapsed_ns(t0)
          snapshots = instrumented ? instrumented.collect_snapshots : [] of MetricsSnapshot
          peak_mem = snapshots.max_of?(&.peak_memory_bytes) || 0_i64
          explain_text = instrumented ? instrumented.explain_analyze : ""

          rec = QueryRecord.new(
            query_id: query_id,
            sql: sql,
            state: "failed",
            started_at_ns: started_at_ns,
            duration_ns: duration_ns,
            output_rows: 0_i64,
            peak_memory_bytes: peak_mem,
            plan_summary: explain_text,
          )
          record(rec, snapshots)
          raise ex
        end
      end
    end
  end
end
