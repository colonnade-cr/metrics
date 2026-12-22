require "deque"
require "sync"
require "querious-engine"

module Querious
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
    struct MetricsSnapshot
      getter operator_name : String
      getter partition : Int32
      getter output_rows : Int64
      getter output_batches : Int64
      getter elapsed_compute_ns : Int64
      getter peak_memory_bytes : Int64
      getter watermarks_seen : Int64
      getter last_watermark_ns : Int64
      getter backpressure_wait_ns : Int64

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
    class OperatorMetrics
      @output_rows = Atomic(Int64).new(0_i64)
      @output_batches = Atomic(Int64).new(0_i64)
      @elapsed_compute_ns = Atomic(Int64).new(0_i64)
      @peak_memory_bytes = Atomic(Int64).new(0_i64)
      @watermarks_seen = Atomic(Int64).new(0_i64)
      @last_watermark_ns = Atomic(Int64).new(0_i64)
      @backpressure_wait_ns = Atomic(Int64).new(0_i64)

      def output_rows : Int64
        @output_rows.get
      end

      def output_batches : Int64
        @output_batches.get
      end

      def elapsed_compute_ns : Int64
        @elapsed_compute_ns.get
      end

      def peak_memory_bytes : Int64
        @peak_memory_bytes.get
      end

      def watermarks_seen : Int64
        @watermarks_seen.get
      end

      def last_watermark_ns : Int64
        @last_watermark_ns.get
      end

      def backpressure_wait_ns : Int64
        @backpressure_wait_ns.get
      end

      @[AlwaysInline]
      def record_batch(rows : Int64) : Nil
        @output_rows.add(rows) if rows > 0
        @output_batches.add(1_i64)
      end

      @[AlwaysInline]
      def add_elapsed_compute_ns(ns : Int64) : Nil
        @elapsed_compute_ns.add(ns) if ns > 0
      end

      def record_memory_bytes(bytes : Int64) : Nil
        return if bytes <= 0
        loop do
          current = @peak_memory_bytes.get
          break if bytes <= current
          _, swapped = @peak_memory_bytes.compare_and_set(current, bytes)
          break if swapped
        end
      end

      @[AlwaysInline]
      def record_watermark(timestamp_ns : Int64) : Nil
        @watermarks_seen.add(1_i64)
        @last_watermark_ns.set(timestamp_ns)
      end

      @[AlwaysInline]
      def add_backpressure_wait_ns(ns : Int64) : Nil
        @backpressure_wait_ns.add(ns) if ns > 0
      end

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
      getter inner : RecordBatchStream
      getter metrics : OperatorMetrics

      @pool : Arrow::MemoryPool

      def initialize(
        @inner : RecordBatchStream,
        @metrics : OperatorMetrics,
        @pool : Arrow::MemoryPool,
      )
      end

      def schema : Arrow::Schema
        @inner.schema
      end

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

      def close : Nil
        @inner.close
      end
    end

    # Transparent `ExecutionPlan` wrapper that instruments every node in a
    # physical plan tree without mutating the original operator instances.
    class InstrumentedExec < ExecutionPlan
      getter inner : ExecutionPlan
      getter metrics : OperatorMetrics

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

      def operator_name : String
        full = @inner.class.name
        if idx = full.rindex("::")
          full[(idx + 2)..]
        else
          full
        end
      end

      def schema : Arrow::Schema
        @inner.schema
      end

      def boundedness : Boundedness
        @inner.boundedness
      end

      def output_partitioning : Partitioning
        @inner.output_partitioning
      end

      def required_input_distribution : Array(Distribution)
        @inner.required_input_distribution
      end

      def output_ordering : Array(Physical::PhysicalSortExpr)?
        @inner.output_ordering
      end

      def children : Array(ExecutionPlan)
        @inner.children
      end

      def with_new_children(children : Array(ExecutionPlan)) : ExecutionPlan
        return self if children.empty? && @inner.children.empty?
        InstrumentedExec.new(@inner.with_new_children(children), @metrics)
      end

      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        InstrumentedStream.new(@inner.execute(partition, context), @metrics, context.memory_pool)
      end

      def snapshot(partition : Int32 = 0) : MetricsSnapshot
        @metrics.snapshot(operator_name, partition)
      end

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
      getter query_id : String
      getter sql : String
      getter state : String
      getter started_at_ns : Int64
      getter duration_ns : Int64
      getter output_rows : Int64
      getter peak_memory_bytes : Int64
      getter plan_summary : String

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
    class QueryRegistry
      private struct Entry
        getter record : QueryRecord
        getter snapshots : Array(MetricsSnapshot)

        def initialize(@record : QueryRecord, @snapshots : Array(MetricsSnapshot))
        end
      end

      getter max_entries : Int32

      @mutex = Sync::Mutex.new
      @entries : Deque(Entry)
      @next_id = Atomic(Int64).new(0_i64)

      def initialize(@max_entries : Int32 = 1_000)
        raise ArgumentError.new("max_entries must be >= 1") if @max_entries < 1
        @entries = Deque(Entry).new(Math.min(@max_entries, 64))
      end

      def record(
        query_record : QueryRecord,
        snapshots : Array(MetricsSnapshot) = [] of MetricsSnapshot,
      ) : Nil
        @mutex.synchronize do
          @entries.shift if @entries.size >= @max_entries
          @entries.push(Entry.new(query_record, snapshots.dup))
        end
      end

      def queries : Array(QueryRecord)
        @mutex.synchronize do
          @entries.map(&.record)
        end
      end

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

      def snapshots_for(query_id : String) : Array(MetricsSnapshot)
        @mutex.synchronize do
          @entries.each do |entry|
            return entry.snapshots.dup if entry.record.query_id == query_id
          end
          [] of MetricsSnapshot
        end
      end

      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      def clear : Nil
        @mutex.synchronize { @entries.clear }
      end

      # Executes `sql` against `session` through a recursively instrumented
      # physical plan, records the `QueryRecord` and operator snapshots in this
      # registry, and returns `{batches, explain_analyze_text, query_record}`.
      #
      # Caller owns the returned `RecordBatch`es and must `#release` them.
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
