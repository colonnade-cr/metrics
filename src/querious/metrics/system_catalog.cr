require "querious-engine"
require "./execution_metrics"

module Querious
  class Session
    # Yields every registered `{catalog_name, catalog_provider}` pair.
    def each_catalog(& : String, CatalogProvider ->) : Nil
      @catalogs.each do |name, provider|
        yield name, provider
      end
    end
  end

  module Metrics
    # Physical execution plan for virtual system tables.
    # Materializes a fresh `RecordBatch` on `context.memory_pool` during
    # `execute` (never holding static off-GC buffers) and applies optional
    # zero-copy projection and fetch limits deterministically.
    class VirtualTableExec < ExecutionPlan
      getter table_name : String
      getter schema : Columnar::Schema
      getter projection : Array(Int32)?
      getter fetch : Int64?

      @full_schema : Columnar::Schema
      @materialize : Proc(Columnar::MemoryPool, Columnar::RecordBatch?)

      def initialize(
        @table_name : String,
        @full_schema : Columnar::Schema,
        @projection : Array(Int32)? = nil,
        @fetch : Int64? = nil,
        &block : Columnar::MemoryPool -> Columnar::RecordBatch?
      )
        @materialize = block
        @schema = if proj = @projection
                    @full_schema.project(proj)
                  else
                    @full_schema
                  end
      end

      def boundedness : Boundedness
        Boundedness::Bounded
      end

      def children : Array(ExecutionPlan)
        [] of ExecutionPlan
      end

      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        raise ArgumentError.new("VirtualTableExec only has 1 partition, got #{partition}") unless partition == 0
        VirtualTableStream.new(@schema, @projection, @fetch, context.memory_pool, context.cancellation, @materialize)
      end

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

      private class VirtualTableStream < RecordBatchStream
        getter schema : Columnar::Schema
        @projection : Array(Int32)?
        @fetch : Int64?
        @pool : Columnar::MemoryPool
        @cancellation : CancellationToken
        @materialize : Proc(Columnar::MemoryPool, Columnar::RecordBatch?)
        @state = 0

        def initialize(@schema, @projection, @fetch, @pool, @cancellation, @materialize)
        end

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

        def close : Nil
          @state = 3
        end
      end
    end

    # Virtual `system.tables` table dynamically enumerating every catalog,
    # schema, and table registered in a `Session`.
    class SystemTablesTable
      include TableProvider

      SCHEMA = Columnar::Schema.new([
        Columnar::Field.new("catalog_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("schema_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("table_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("boundedness", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("column_count", Columnar::DataType.int32, nullable: false),
      ])

      @session : Session

      def initialize(@session : Session)
      end

      def schema : Columnar::Schema
        SCHEMA
      end

      def boundedness : Boundedness
        Boundedness::Bounded
      end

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

          cols = Array(Columnar::ColumnArray).new(5)
          begin
            cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[0]), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[1]), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[2]), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[3]), pool: pool)
            cols << Columnar::Int32Array.from_values(rows.map(&.[4]), pool: pool)
            Columnar::RecordBatch.new(SCHEMA, cols)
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

      SCHEMA = Columnar::Schema.new([
        Columnar::Field.new("query_id", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("sql", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("state", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("duration_ns", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("output_rows", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("peak_memory_bytes", Columnar::DataType.int64, nullable: false),
      ])

      @registry : QueryRegistry

      def initialize(@registry : QueryRegistry)
      end

      def schema : Columnar::Schema
        SCHEMA
      end

      def boundedness : Boundedness
        Boundedness::Bounded
      end

      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        registry = @registry
        VirtualTableExec.new("system.queries", SCHEMA, projection, fetch) do |pool|
          records = registry.queries
          next nil if records.empty?

          cols = Array(Columnar::ColumnArray).new(6)
          begin
            cols << Columnar::Utf8ViewArray.from_values(records.map(&.query_id), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(records.map(&.sql), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(records.map(&.state), pool: pool)
            cols << Columnar::Int64Array.from_values(records.map(&.duration_ns), pool: pool)
            cols << Columnar::Int64Array.from_values(records.map(&.output_rows), pool: pool)
            cols << Columnar::Int64Array.from_values(records.map(&.peak_memory_bytes), pool: pool)
            Columnar::RecordBatch.new(SCHEMA, cols)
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

      SCHEMA = Columnar::Schema.new([
        Columnar::Field.new("query_id", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("operator_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("output_rows", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("output_batches", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("elapsed_compute_ns", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("peak_memory_bytes", Columnar::DataType.int64, nullable: false),
      ])

      @registry : QueryRegistry

      def initialize(@registry : QueryRegistry)
      end

      def schema : Columnar::Schema
        SCHEMA
      end

      def boundedness : Boundedness
        Boundedness::Bounded
      end

      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        registry = @registry
        VirtualTableExec.new("system.metrics", SCHEMA, projection, fetch) do |pool|
          entries = registry.all_snapshots
          next nil if entries.empty?

          cols = Array(Columnar::ColumnArray).new(6)
          begin
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.[0]), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.[1].operator_name), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.[1].output_rows), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.[1].output_batches), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.[1].elapsed_compute_ns), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.[1].peak_memory_bytes), pool: pool)
            Columnar::RecordBatch.new(SCHEMA, cols)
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

      def initialize(session : Session, registry : QueryRegistry)
        @tables = {
          "tables"  => SystemTablesTable.new(session).as(TableProvider),
          "queries" => SystemQueriesTable.new(registry).as(TableProvider),
          "metrics" => SystemMetricsTable.new(registry).as(TableProvider),
        }
      end

      def table_names : Array(String)
        @tables.keys
      end

      def table?(name : String) : TableProvider?
        @tables[name]?
      end
    end

    # Virtual `CatalogProvider` wrapping `SystemSchemaProvider` under the
    # `"system"` schema.
    class SystemCatalogProvider
      include CatalogProvider

      @schemas : Hash(String, SchemaProvider)

      def initialize(session : Session, registry : QueryRegistry)
        @schemas = {
          "system" => SystemSchemaProvider.new(session, registry).as(SchemaProvider),
        }
      end

      def schema_names : Array(String)
        @schemas.keys
      end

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
