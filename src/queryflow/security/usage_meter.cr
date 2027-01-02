require "json"
require "sync"

module QueryFlow
  # Atomic per-tenant usage metering with Prometheus and JSON billing export.
  module Security
    # Immutable point-in-time billing & telemetry usage snapshot for one tenant.
    struct TenantUsageSnapshot
      # Tenant identifier owning these usage counters.
      getter tenant_id : String
      # Cumulative raw payload bytes ingested.
      getter ingested_bytes : Int64
      # Cumulative trace spans ingested.
      getter ingested_spans : Int64
      # Cumulative log records ingested.
      getter ingested_logs : Int64
      # Cumulative metric datapoints ingested.
      getter ingested_datapoints : Int64
      # Cumulative profile samples ingested.
      getter ingested_profiles : Int64
      # Current cold storage footprint in bytes.
      getter stored_cold_bytes : Int64
      # Cumulative bytes scanned across queries.
      getter queried_bytes : Int64
      # Cumulative number of queries executed.
      getter query_count : Int64

      # Creates a `TenantUsageSnapshot` for `tenant_id` with optional counter values.
      def initialize(
        @tenant_id : String,
        @ingested_bytes : Int64 = 0_i64,
        @ingested_spans : Int64 = 0_i64,
        @ingested_logs : Int64 = 0_i64,
        @ingested_datapoints : Int64 = 0_i64,
        @ingested_profiles : Int64 = 0_i64,
        @stored_cold_bytes : Int64 = 0_i64,
        @queried_bytes : Int64 = 0_i64,
        @query_count : Int64 = 0_i64,
      )
      end

      # Serializes this usage snapshot as a JSON object into `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "tenant_id", @tenant_id
          json.field "ingested_bytes", @ingested_bytes
          json.field "ingested_spans", @ingested_spans
          json.field "ingested_logs", @ingested_logs
          json.field "ingested_datapoints", @ingested_datapoints
          json.field "ingested_profiles", @ingested_profiles
          json.field "stored_cold_bytes", @stored_cold_bytes
          json.field "queried_bytes", @queried_bytes
          json.field "query_count", @query_count
        end
      end
    end

    # Thread-safe atomic per-tenant usage meter tracking ingestion volume,
    # signal counts, cold storage footprint, and query scan volume, with export
    # to Prometheus exposition text and JSON billing summaries.
    #
    # ```
    # meter = QueryFlow::Security::UsageMeter.new
    # meter.record_ingest("acme", bytes: 4096_i64, spans: 25_i64)
    # meter.record_query("acme", queried_bytes: 1024_i64)
    # puts meter.to_prometheus
    # ```
    class UsageMeter
      # Atomic per-tenant ingestion, cold-storage, and query-volume counters.
      private class TenantCounters
        @ingested_bytes = Atomic(Int64).new(0_i64)
        @ingested_spans = Atomic(Int64).new(0_i64)
        @ingested_logs = Atomic(Int64).new(0_i64)
        @ingested_datapoints = Atomic(Int64).new(0_i64)
        @ingested_profiles = Atomic(Int64).new(0_i64)
        @stored_cold_bytes = Atomic(Int64).new(0_i64)
        @queried_bytes = Atomic(Int64).new(0_i64)
        @query_count = Atomic(Int64).new(0_i64)

        # Atomically increments positive ingest byte and signal counters.
        def add_ingest(
          bytes : Int64,
          spans : Int64,
          logs : Int64,
          datapoints : Int64,
          profiles : Int64,
        ) : Nil
          @ingested_bytes.add(bytes) if bytes > 0
          @ingested_spans.add(spans) if spans > 0
          @ingested_logs.add(logs) if logs > 0
          @ingested_datapoints.add(datapoints) if datapoints > 0
          @ingested_profiles.add(profiles) if profiles > 0
        end

        # Sets the cold storage byte gauge, clamping negative values to `0`.
        def set_stored_cold_bytes(bytes : Int64) : Nil
          @stored_cold_bytes.set(bytes < 0_i64 ? 0_i64 : bytes)
        end

        # Adjusts the cold storage byte gauge by `delta`.
        def add_stored_cold_bytes(delta : Int64) : Nil
          @stored_cold_bytes.add(delta) if delta != 0
        end

        # Atomically increments queried bytes and query count counters.
        def add_query(queried_bytes : Int64, count : Int64) : Nil
          @queried_bytes.add(queried_bytes) if queried_bytes > 0
          @query_count.add(count) if count > 0
        end

        # Captures an immutable `TenantUsageSnapshot` of all current counters.
        def snapshot(tenant_id : String) : TenantUsageSnapshot
          TenantUsageSnapshot.new(
            tenant_id: tenant_id,
            ingested_bytes: @ingested_bytes.get,
            ingested_spans: @ingested_spans.get,
            ingested_logs: @ingested_logs.get,
            ingested_datapoints: @ingested_datapoints.get,
            ingested_profiles: @ingested_profiles.get,
            stored_cold_bytes: @stored_cold_bytes.get,
            queried_bytes: @queried_bytes.get,
            query_count: @query_count.get,
          )
        end
      end

      @mutex = Sync::RWLock.new
      @tenants = {} of String => TenantCounters

      # Records ingested bytes and signal counts for `tenant_id`.
      def record_ingest(
        tenant_id : String,
        bytes : Int64 = 0_i64,
        spans : Int64 = 0_i64,
        logs : Int64 = 0_i64,
        datapoints : Int64 = 0_i64,
        profiles : Int64 = 0_i64,
      ) : Nil
        counters_for(tenant_id).add_ingest(bytes, spans, logs, datapoints, profiles)
      end

      # Sets the current cold storage gauge in bytes for `tenant_id` (clamped at `0`).
      def set_stored_cold_bytes(tenant_id : String, bytes : Int64) : Nil
        counters_for(tenant_id).set_stored_cold_bytes(bytes)
      end

      # Adjusts the cold storage gauge for `tenant_id` by `delta` bytes (positive or negative).
      def add_stored_cold_bytes(tenant_id : String, delta : Int64) : Nil
        counters_for(tenant_id).add_stored_cold_bytes(delta)
      end

      # Records query execution volume (`queried_bytes` and `count`) for `tenant_id`.
      def record_query(
        tenant_id : String,
        queried_bytes : Int64 = 0_i64,
        count : Int64 = 1_i64,
      ) : Nil
        counters_for(tenant_id).add_query(queried_bytes, count)
      end

      # Returns a point-in-time `TenantUsageSnapshot` for `tenant_id`
      # (or a zeroed snapshot if the tenant has not recorded any usage yet).
      def snapshot(tenant_id : String) : TenantUsageSnapshot
        counters = @mutex.read { @tenants[tenant_id]? }
        counters ? counters.snapshot(tenant_id) : TenantUsageSnapshot.new(tenant_id)
      end

      # Returns point-in-time `TenantUsageSnapshot`s for all tracked tenants,
      # sorted lexicographically by `tenant_id`.
      def snapshots : Array(TenantUsageSnapshot)
        pairs = @mutex.read { @tenants.to_a }
        pairs.sort_by!(&.[0])
        pairs.map { |(tid, c)| c.snapshot(tid) }
      end

      # Exports all tenant counters in Prometheus text exposition format (0.0.4).
      def to_prometheus : String
        snaps = snapshots
        String.build do |io|
          write_prom_metric(io, "queryflow_tenant_ingested_bytes_total", "counter", "Total bytes ingested per tenant.", snaps, &.ingested_bytes)
          write_prom_metric(io, "queryflow_tenant_ingested_spans_total", "counter", "Total trace spans ingested per tenant.", snaps, &.ingested_spans)
          write_prom_metric(io, "queryflow_tenant_ingested_logs_total", "counter", "Total log records ingested per tenant.", snaps, &.ingested_logs)
          write_prom_metric(io, "queryflow_tenant_ingested_datapoints_total", "counter", "Total metric datapoints ingested per tenant.", snaps, &.ingested_datapoints)
          write_prom_metric(io, "queryflow_tenant_ingested_profiles_total", "counter", "Total profile samples ingested per tenant.", snaps, &.ingested_profiles)
          write_prom_metric(io, "queryflow_tenant_stored_cold_bytes", "gauge", "Current cold storage bytes retained per tenant.", snaps, &.stored_cold_bytes)
          write_prom_metric(io, "queryflow_tenant_queried_bytes_total", "counter", "Total bytes scanned/queried per tenant.", snaps, &.queried_bytes)
          write_prom_metric(io, "queryflow_tenant_queries_total", "counter", "Total queries executed per tenant.", snaps, &.query_count)
        end
      end

      # Backward-compatible overload accepting a positional `Time` timestamp.
      def to_billing_json(at : Time) : String
        to_billing_json(tenant_id: nil, generated_at: at)
      end

      # Renders a structured JSON billing summary across all tenants, or scoped
      # strictly to `tenant_id` when specified.
      def to_billing_json(tenant_id : String? = nil, generated_at : Time = Time.utc) : String
        snaps = if tid = tenant_id
                  [snapshot(tid)]
                else
                  snapshots
                end
        total_ingested_bytes = 0_i64
        total_spans = 0_i64
        total_logs = 0_i64
        total_datapoints = 0_i64
        total_profiles = 0_i64
        total_cold_bytes = 0_i64
        total_queried_bytes = 0_i64
        total_queries = 0_i64

        snaps.each do |s|
          total_ingested_bytes += s.ingested_bytes
          total_spans += s.ingested_spans
          total_logs += s.ingested_logs
          total_datapoints += s.ingested_datapoints
          total_profiles += s.ingested_profiles
          total_cold_bytes += s.stored_cold_bytes
          total_queried_bytes += s.queried_bytes
          total_queries += s.query_count
        end

        JSON.build do |json|
          json.object do
            json.field "generated_at", generated_at.to_rfc3339
            json.field "tenant_count", snaps.size
            json.field "totals" do
              json.object do
                json.field "ingested_bytes", total_ingested_bytes
                json.field "ingested_spans", total_spans
                json.field "ingested_logs", total_logs
                json.field "ingested_datapoints", total_datapoints
                json.field "ingested_profiles", total_profiles
                json.field "stored_cold_bytes", total_cold_bytes
                json.field "queried_bytes", total_queried_bytes
                json.field "query_count", total_queries
              end
            end
            json.field "tenants" do
              json.array do
                snaps.each(&.to_json(json))
              end
            end
          end
        end
      end

      # Returns or lazily allocates `TenantCounters` for `tenant_id`.
      private def counters_for(tenant_id : String) : TenantCounters
        if existing = @mutex.read { @tenants[tenant_id]? }
          return existing
        end
        @mutex.write do
          @tenants[tenant_id] ||= TenantCounters.new
        end
      end

      # Writes a single Prometheus metric family (`# HELP`, `# TYPE`, and per-tenant samples) to `io`.
      private def write_prom_metric(
        io : IO,
        name : String,
        kind : String,
        help : String,
        snaps : Array(TenantUsageSnapshot),
        &block : TenantUsageSnapshot -> Int64
      ) : Nil
        io << "# HELP " << name << ' ' << help << '\n'
        io << "# TYPE " << name << ' ' << kind << '\n'
        snaps.each do |s|
          escaped = s.tenant_id.gsub('\\', "\\\\").gsub('"', "\\\"").gsub('\n', "\\n")
          io << name << "{tenant=\"" << escaped << "\"} " << yield(s) << '\n'
        end
      end
    end
  end
end
