require "queryflow-engine"
require "./execution_metrics"

module QueryFlow
  # Catalog-enumeration helper on `QueryFlow::Session` for virtual `system` tables.
  class Session
    # Yields every registered `{catalog_name, catalog_provider}` pair.
    def each_catalog(& : String, CatalogProvider ->) : Nil
      @catalogs.each do |name, provider|
        yield name, provider
      end
    end
  end

  # Virtual `system.tables`, `system.queries`, and `system.metrics` introspection tables.
  module Metrics
    # Physical execution plan for virtual system tables.
    # Materializes a fresh `RecordBatch` on `context.memory_pool` during
    # `execute` (never holding static off-GC buffers) and applies optional
    # zero-copy projection and fetch limits deterministically.
    class VirtualTableExec < ExecutionPlan
      # Qualified name of the virtual table (for example, `"system.tables"`).
      getter table_name : String
      # Output `Arrow::Schema` after applying `#projection`.
      getter schema : Arrow::Schema
      # Optional column projection indices applied to materialized batches.
      getter projection : Array(Int32)?
      # Optional maximum row limit applied to materialized batches.
      getter fetch : Int64?

      @full_schema : Arrow::Schema
      @materialize : Proc(Arrow::MemoryPool, Arrow::RecordBatch?)

      # Creates a `VirtualTableExec` whose block materializes a fresh `Arrow::RecordBatch`
      # on demand using the provided `Arrow::MemoryPool`.
      def initialize(
        @table_name : String,
        @full_schema : Arrow::Schema,
        @projection : Array(Int32)? = nil,
        @fetch : Int64? = nil,
        &block : Arrow::MemoryPool -> Arrow::RecordBatch?
      )
        @materialize = block
        @schema = if proj = @projection
                    @full_schema.project(proj)
                  else
                    @full_schema
                  end
      end

      # Always returns `Boundedness::Bounded`.
      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Always returns an empty array because virtual tables are leaf operators.
      def children : Array(ExecutionPlan)
        [] of ExecutionPlan
      end

      # Executes partition `0` and returns a single-partition `RecordBatchStream`.
      # Raises `ArgumentError` if `partition != 0`.
      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        raise ArgumentError.new("VirtualTableExec only has 1 partition, got #{partition}") unless partition == 0
        VirtualTableStream.new(@schema, @projection, @fetch, context.memory_pool, context.cancellation, @materialize)
      end

      # Writes a human-readable operator summary (table name, projection, fetch) to `io`.
      def describe(io : IO, indent : Int32 = 0) : Nil
        parts = ["VirtualTableExec: table=#{@table_name}"]
        if proj = @projection
          parts << "projection=[#{proj.join(", ")}]"
        end
        if f = @fetch
          parts << "fetch=#{f}"
        end
        write_line(io, indent, parts.join(' '))
      end

      # Single-batch `RecordBatchStream` that lazily materializes a virtual table
      # snapshot on first pull, applies projection/fetch slicing, and emits a final
      # `Watermark::MAX` before `EndOfStream`.
      private class VirtualTableStream < RecordBatchStream
        # Projected output `Arrow::Schema` of this stream.
        getter schema : Arrow::Schema
        @projection : Array(Int32)?
        @fetch : Int64?
        @pool : Arrow::MemoryPool
        @cancellation : CancellationToken
        @materialize : Proc(Arrow::MemoryPool, Arrow::RecordBatch?)
        @state = 0

        # Creates a `VirtualTableStream` with the given output schema, projection, fetch limit,
        # memory pool, cancellation token, and materialization callback.
        def initialize(@schema, @projection, @fetch, @pool, @cancellation, @materialize)
        end

        # Advances the stream state machine: materializes and slices the batch on pull 0,
        # emits `Watermark::MAX` on pull 1, and `EndOfStream` thereafter.
        def next_message : StreamMessage
          return EndOfStream.new if @state >= 2 || @cancellation.cancelled?

          case @state
          when 0
            @state = 1
            if (f = @fetch) && f <= 0
              @state = 2
              return Watermark::MAX
            end

            raw = @materialize.call(@pool)
            if raw.nil?
              @state = 2
              return Watermark::MAX
            end

            if raw.empty?
              raw.release
              @state = 2
              return Watermark::MAX
            end

            batch = raw
            begin
              if proj = @projection
                projected = batch.project(proj)
                batch.release
                batch = projected
              end

              if (f = @fetch) && batch.row_count.to_i64 > f
                sliced = batch.slice(0, f.to_i32)
                batch.release
                batch = sliced
              end
            rescue ex
              batch.release
              raise ex
            end

            batch
          when 1
            @state = 2
            Watermark::MAX
          else
            @state = 3
            EndOfStream.new
          end
        end

        # Marks this stream closed so subsequent pulls return `EndOfStream`.
        def close : Nil
          @state = 3
        end
      end
    end

    # Virtual `system.tables` table dynamically enumerating every catalog,
    # schema, and table registered in a `Session`.
    #
    # ```
    # session = QueryFlow::Session.new
    # session.register_system_schema
    # batches = session.collect(session.sql("SELECT catalog_name, table_name FROM system.tables"))
    # batches.each(&.release)
    # ```
    class SystemTablesTable
      include TableProvider

      # Fixed Arrow schema for `system.tables`.
      SCHEMA = Arrow::Schema.new([
        Arrow::Field.new("catalog_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("schema_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("table_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("boundedness", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("column_count", Arrow::DataType.int32, nullable: false),
      ])

      @session : Session

      # Creates a `SystemTablesTable` backed by `session`.
      def initialize(@session : Session)
      end

      # Returns `SCHEMA`.
      def schema : Arrow::Schema
        SCHEMA
      end

      # Always returns `Boundedness::Bounded`.
      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Builds a `VirtualTableExec` scanning all registered tables in the session.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        session = @session
        VirtualTableExec.new("system.tables", SCHEMA, projection, fetch) do |pool|
          rows = [] of {String, String, String, String, Int32}
          session.each_catalog do |cat_name, cat|
            cat.schema_names.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              sch.table_names.each do |tbl_name|
                tbl = sch.table?(tbl_name)
                next unless tbl
                rows << {cat_name, sch_name, tbl_name, tbl.boundedness.to_s, tbl.schema.size.to_i32}
              end
            end
          end

          next nil if rows.empty?

          rows.sort_by! { |r| {r[0], r[1], r[2]} }

          cols = Array(Arrow::ColumnArray).new(5)
          begin
            cols << Arrow::Utf8ViewArray.from_values(rows.map(&.[0]), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(rows.map(&.[1]), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(rows.map(&.[2]), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(rows.map(&.[3]), pool: pool)
            cols << Arrow::Int32Array.from_values(rows.map(&.[4]), pool: pool)
            Arrow::RecordBatch.new(SCHEMA, cols)
          rescue ex
            cols.each(&.release)
            raise ex
          end
        end
      end
    end

    # Virtual `system.queries` table dynamically materializing query execution
    # history from a `QueryRegistry`.
    class SystemQueriesTable
      include TableProvider

      # Fixed Arrow schema for `system.queries`.
      SCHEMA = Arrow::Schema.new([
        Arrow::Field.new("query_id", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("sql", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("state", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("duration_ns", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("output_rows", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("peak_memory_bytes", Arrow::DataType.int64, nullable: false),
      ])

      @registry : QueryRegistry

      # Creates a `SystemQueriesTable` reading query history from `registry`.
      def initialize(@registry : QueryRegistry)
      end

      # Returns `SCHEMA`.
      def schema : Arrow::Schema
        SCHEMA
      end

      # Always returns `Boundedness::Bounded`.
      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Builds a `VirtualTableExec` scanning recorded queries in the registry.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        registry = @registry
        VirtualTableExec.new("system.queries", SCHEMA, projection, fetch) do |pool|
          records = registry.queries
          next nil if records.empty?

          cols = Array(Arrow::ColumnArray).new(6)
          begin
            cols << Arrow::Utf8ViewArray.from_values(records.map(&.query_id), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(records.map(&.sql), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(records.map(&.state), pool: pool)
            cols << Arrow::Int64Array.from_values(records.map(&.duration_ns), pool: pool)
            cols << Arrow::Int64Array.from_values(records.map(&.output_rows), pool: pool)
            cols << Arrow::Int64Array.from_values(records.map(&.peak_memory_bytes), pool: pool)
            Arrow::RecordBatch.new(SCHEMA, cols)
          rescue ex
            cols.each(&.release)
            raise ex
          end
        end
      end
    end

    # Virtual `system.metrics` table dynamically materializing per-operator
    # `MetricsSnapshot` telemetry from a `QueryRegistry`.
    class SystemMetricsTable
      include TableProvider

      # Fixed Arrow schema for `system.metrics`.
      SCHEMA = Arrow::Schema.new([
        Arrow::Field.new("query_id", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("operator_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("output_rows", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("output_batches", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("elapsed_compute_ns", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("peak_memory_bytes", Arrow::DataType.int64, nullable: false),
      ])

      @registry : QueryRegistry

      # Creates a `SystemMetricsTable` reading per-operator snapshots from `registry`.
      def initialize(@registry : QueryRegistry)
      end

      # Returns `SCHEMA`.
      def schema : Arrow::Schema
        SCHEMA
      end

      # Always returns `Boundedness::Bounded`.
      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Builds a `VirtualTableExec` scanning per-operator metrics in the registry.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        registry = @registry
        VirtualTableExec.new("system.metrics", SCHEMA, projection, fetch) do |pool|
          entries = registry.all_snapshots
          next nil if entries.empty?

          cols = Array(Arrow::ColumnArray).new(6)
          begin
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.[0]), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.[1].operator_name), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.[1].output_rows), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.[1].output_batches), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.[1].elapsed_compute_ns), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.[1].peak_memory_bytes), pool: pool)
            Arrow::RecordBatch.new(SCHEMA, cols)
          rescue ex
            cols.each(&.release)
            raise ex
          end
        end
      end
    end

    # Virtual `SchemaProvider` exposing `tables`, `queries`, and `metrics`.
    class SystemSchemaProvider
      include SchemaProvider

      @tables : Hash(String, TableProvider)

      # Creates a `SystemSchemaProvider` backed by `session` and `registry`.
      def initialize(session : Session, registry : QueryRegistry)
        @tables = {
          "tables"  => SystemTablesTable.new(session).as(TableProvider),
          "queries" => SystemQueriesTable.new(registry).as(TableProvider),
          "metrics" => SystemMetricsTable.new(registry).as(TableProvider),
        }
      end

      # Returns the names of the virtual system tables (`"tables"`, `"queries"`, `"metrics"`).
      def table_names : Array(String)
        @tables.keys
      end

      # Looks up a virtual system table by `name`, returning `nil` if unknown.
      def table?(name : String) : TableProvider?
        @tables[name]?
      end
    end

    # Virtual `CatalogProvider` wrapping `SystemSchemaProvider` under the
    # `"system"` schema.
    class SystemCatalogProvider
      include CatalogProvider

      @schemas : Hash(String, SchemaProvider)

      # Creates a `SystemCatalogProvider` backed by `session` and `registry`.
      def initialize(session : Session, registry : QueryRegistry)
        @schemas = {
          "system" => SystemSchemaProvider.new(session, registry).as(SchemaProvider),
        }
      end

      # Returns the schema names exposed by this catalog (`["system"]`).
      def schema_names : Array(String)
        @schemas.keys
      end

      # Looks up a schema by `name`, returning `nil` if unknown.
      def schema?(name : String) : SchemaProvider?
        @schemas[name]?
      end
    end

    # Registers the virtual `"system"` schema (`system.tables`, `system.queries`,
    # `system.metrics`) on `session.default_catalog` so 2-part references like
    # `SELECT * FROM system.tables` resolve directly.
    def self.register_system_schema(
      session : Session,
      registry : QueryRegistry = QueryRegistry.new,
    ) : QueryRegistry
      session.register_schema("system", SystemSchemaProvider.new(session, registry))
      registry
    end
  end
end
