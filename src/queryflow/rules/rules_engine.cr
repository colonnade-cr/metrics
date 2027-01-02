require "digest/sha256"
require "http/client"
require "json"
require "sync"
require "queryflow-engine"

module QueryFlow
  # Continuous SQL recording rules, threshold/row-count alerting rules, silences, and sinks.
  module Rules
    # State machine for continuous alerting rules:
    # `Inactive -> Pending (waiting for `for_duration`) -> Firing -> Resolved`.
    enum AlertState : UInt8
      # Alert condition is not currently met.
      Inactive
      # Alert condition is met, waiting for `AlertRule#for_duration` to elapse.
      Pending
      # Alert has fired and notifications have been dispatched (unless silenced).
      Firing
      # Previously firing alert whose condition cleared on the latest evaluation.
      Resolved
    end

    # Numeric comparison operators for `AlertCondition`.
    enum ComparisonOp : UInt8
      # Strictly greater than (`>`).
      GreaterThan
      # Greater than or equal to (`>=`).
      GreaterOrEqual
      # Strictly less than (`<`).
      LessThan
      # Less than or equal to (`<=`).
      LessOrEqual
      # Equal to (`==`).
      Equal
      # Not equal to (`!=`).
      NotEqual

      # Evaluates `lhs <op> rhs` for this comparison operator.
      def compare(lhs : Float64, rhs : Float64) : Bool
        case self
        when GreaterThan    then lhs > rhs
        when GreaterOrEqual then lhs >= rhs
        when LessThan       then lhs < rhs
        when LessOrEqual    then lhs <= rhs
        when Equal          then lhs == rhs
        when NotEqual       then lhs != rhs
        else                     false
        end
      end
    end

    # Defines how SQL query results trigger an `AlertRule`:
    # - Row-count threshold (`min_rows`: triggers when matching row count >= `min_rows`)
    # - Column threshold (`value_column`, `op`, `threshold`: triggers for each row
    #   whose numeric value satisfies `value <op> threshold`)
    # Both can be combined: if `value_column` is set, rows are first filtered by the
    # threshold; if `min_rows` is also set, the filtered row count must be >= `min_rows`.
    #
    # ```
    # cond = QueryFlow::Rules::AlertCondition.threshold(
    #   "error_rate",
    #   QueryFlow::Rules::ComparisonOp::GreaterThan,
    #   0.05,
    # )
    # ```
    struct AlertCondition
      # Optional numeric result column checked against `#op` and `#threshold`.
      getter value_column : String?
      # Comparison operator applied when `#value_column` is set.
      getter op : ComparisonOp
      # Numeric threshold compared against `#value_column`.
      getter threshold : Float64
      # Optional minimum number of matching rows required to trigger the alert.
      getter min_rows : Int64?

      # Creates an `AlertCondition` combining optional column threshold and row-count checks.
      def initialize(
        @value_column : String? = nil,
        @op : ComparisonOp = ComparisonOp::GreaterThan,
        @threshold : Float64 = 0.0,
        @min_rows : Int64? = nil,
      )
      end

      # Creates a row-count condition that triggers when at least `min_rows` rows are returned.
      def self.row_count(min_rows : Int64 = 1_i64) : AlertCondition
        new(value_column: nil, min_rows: min_rows)
      end

      # Creates a column-threshold condition checking `row[column] <op> value`.
      def self.threshold(
        column : String,
        op : ComparisonOp = ComparisonOp::GreaterThan,
        value : Float64 = 0.0,
      ) : AlertCondition
        new(value_column: column, op: op, threshold: value)
      end

      # Evaluates this condition against a single decoded SQL result `row`,
      # returning `{matched?, extracted_value}`.
      def matches_row?(row : Hash(String, JSON::Any)) : {Bool, Float64?}
        if col = @value_column
          val = extract_numeric(row[col]?)
          return {false, nil} unless val
          {@op.compare(val, @threshold), val}
        else
          {true, nil}
        end
      end

      # Extracts a `Float64` from a numeric or numeric-string `JSON::Any`, or `nil` otherwise.
      private def extract_numeric(any : JSON::Any?) : Float64?
        return nil unless any
        case raw = any.raw
        when Float64 then raw
        when Int64   then raw.to_f64
        when String  then raw.to_f64?
        else              nil
        end
      end
    end

    # Continuous recording rule: evaluates `sql` every `interval` and appends
    # materialized result batches into `target_table` on the session.
    #
    # ```
    # rule = QueryFlow::Rules::RecordingRule.new(
    #   name: "req_per_service",
    #   sql: "SELECT service, COUNT(*) AS cnt FROM events GROUP BY service",
    #   target_table: "service_counts",
    #   interval: 30.seconds,
    # )
    # ```
    struct RecordingRule
      # Unique recording rule name within `#tenant_id`.
      getter name : String
      # SQL query evaluated on every tick.
      getter sql : String
      # Destination materialized table name (cannot be a protected core signal table).
      getter target_table : String
      # Evaluation cadence for background scheduling.
      getter interval : Time::Span
      # Tenant namespace owning this recording rule.
      getter tenant_id : String
      # Optional static metadata labels attached to the rule.
      getter labels : Hash(String, String)
      # Whether this rule is active during scheduled and manual evaluations.
      getter? enabled : Bool

      # Creates a `RecordingRule`. Raises `ArgumentError` if `name`, `sql`, or
      # `target_table` is blank, or if `target_table` collides with a core signal table.
      def initialize(
        @name : String,
        @sql : String,
        @target_table : String,
        @interval : Time::Span = 1.minute,
        @tenant_id : String = "default",
        @labels : Hash(String, String) = {} of String => String,
        @enabled : Bool = true,
      )
        raise ArgumentError.new("RecordingRule name cannot be empty") if @name.strip.empty?
        raise ArgumentError.new("RecordingRule sql cannot be empty") if @sql.strip.empty?
        raise ArgumentError.new("RecordingRule target_table cannot be empty") if @target_table.strip.empty?
        if RulesEngine::PROTECTED_SIGNAL_TABLES.includes?(@target_table.strip.downcase)
          raise ArgumentError.new("RecordingRule target_table '#{@target_table}' cannot overwrite core signal table")
        end
      end
    end

    # Continuous alerting rule evaluated on `interval` with `for_duration`
    # hysteresis (`Pending -> Firing -> Resolved`) and fingerprint deduplication.
    struct AlertRule
      # Unique alert rule name within `#tenant_id`.
      getter name : String
      # SQL query evaluated on every tick.
      getter sql : String
      # Evaluation cadence for background scheduling.
      getter interval : Time::Span
      # Trigger condition evaluated against SQL query result rows.
      getter condition : AlertCondition
      # Minimum duration the condition must hold before transitioning `Pending -> Firing`.
      getter for_duration : Time::Span
      # Alert severity label (for example, `"warning"` or `"critical"`).
      getter severity : String
      # Static labels merged into every `AlertFinding` produced by this rule.
      getter labels : Hash(String, String)
      # Human-readable annotations (for example, `"summary"`, `"description"`).
      getter annotations : Hash(String, String)
      # Tenant namespace owning this alert rule.
      getter tenant_id : String
      # Result column names copied into alert labels to group and fingerprint distinct instances.
      getter group_by_columns : Array(String)
      # Whether this rule is active during scheduled and manual evaluations.
      getter? enabled : Bool

      # Creates an `AlertRule`. Raises `ArgumentError` if `name` or `sql` is blank.
      def initialize(
        @name : String,
        @sql : String,
        @condition : AlertCondition = AlertCondition.row_count(1_i64),
        @interval : Time::Span = 1.minute,
        @for_duration : Time::Span = Time::Span.zero,
        @severity : String = "warning",
        @labels : Hash(String, String) = {} of String => String,
        @annotations : Hash(String, String) = {} of String => String,
        @tenant_id : String = "default",
        @group_by_columns : Array(String) = [] of String,
        @enabled : Bool = true,
      )
        raise ArgumentError.new("AlertRule name cannot be empty") if @name.strip.empty?
        raise ArgumentError.new("AlertRule sql cannot be empty") if @sql.strip.empty?
      end
    end

    # Single label matcher used by `Silence` rules (`=`, `!=`, `=~`, `!~`).
    struct LabelMatcher
      # Label key inspected in the alert's label map.
      getter name : String
      # Exact string or regular expression pattern to match against.
      getter value : String
      # Whether `#value` is compiled and evaluated as a `Regex`.
      getter? is_regex : Bool
      # Whether the matcher requires equality (`true`) or inequality (`false`).
      getter? is_equal : Bool

      @regex : Regex?

      # Creates a `LabelMatcher`, compiling `value` as a `Regex` when `is_regex` is `true`.
      def initialize(
        @name : String,
        @value : String,
        @is_regex : Bool = false,
        @is_equal : Bool = true,
      )
        @regex = @is_regex ? Regex.new(@value) : nil
      end

      # Returns `true` if `labels` satisfies this matcher.
      def matches?(labels : Hash(String, String)) : Bool
        actual = labels[@name]? || ""
        matched = if re = @regex
                    re.matches?(actual)
                  else
                    actual == @value
                  end
        @is_equal ? matched : !matched
      end
    end

    # Time-bounded silence suppressing alert notifications whose labels satisfy
    # all `matchers` during `[starts_at, ends_at]`.
    struct Silence
      # Unique silence identifier within `#tenant_id`.
      getter id : String
      # Label matchers that must all match for this silence to suppress an alert.
      getter matchers : Array(LabelMatcher)
      # Inclusive start time of the silence window.
      getter starts_at : Time
      # Inclusive end time of the silence window.
      getter ends_at : Time
      # Operator or principal who created the silence.
      getter created_by : String
      # Human-readable reason or ticket link explaining the silence.
      getter comment : String
      # Tenant namespace to which this silence applies.
      getter tenant_id : String

      # Creates a time-bounded `Silence`.
      def initialize(
        @id : String,
        @matchers : Array(LabelMatcher),
        @starts_at : Time,
        @ends_at : Time,
        @created_by : String = "",
        @comment : String = "",
        @tenant_id : String = "default",
      )
      end

      # Returns `true` if `at` falls within `[starts_at, ends_at]`.
      def active?(at : Time = Time.utc) : Bool
        at >= @starts_at && at <= @ends_at
      end

      # Returns `true` if this silence is active at `at`, has at least one matcher,
      # and every matcher matches `labels`.
      def matches?(labels : Hash(String, String), at : Time = Time.utc) : Bool
        return false unless active?(at)
        return false if @matchers.empty?
        @matchers.all?(&.matches?(labels))
      end
    end

    # Concrete alert instance identified by a deterministic `fingerprint`.
    struct AlertFinding
      # Deterministic SHA-256 hex fingerprint identifying this alert series.
      getter fingerprint : String
      # Name of the `AlertRule` that produced this finding.
      getter rule_name : String
      # Tenant identifier owning the alert.
      getter tenant_id : String
      # Current alert lifecycle state (`Pending`, `Firing`, `Resolved`, or `Inactive`).
      getter state : AlertState
      # Alert severity label.
      getter severity : String
      # Merged rule and grouped row labels.
      getter labels : Hash(String, String)
      # Rule annotations attached to the finding.
      getter annotations : Hash(String, String)
      # Numeric trigger value extracted from the query result, if applicable.
      getter value : Float64?
      # Number of matching rows associated with this fingerprint.
      getter row_count : Int64
      # Timestamp when this alert instance first entered `Pending` or `Firing`.
      getter starts_at : Time
      # Timestamp when this alert instance transitioned to `Resolved`, or `nil` while active.
      getter ends_at : Time?
      # Timestamp of the most recent evaluation that updated this finding.
      getter updated_at : Time
      # Whether notifications for this finding were suppressed by an active `Silence`.
      getter? silenced : Bool

      # Creates an `AlertFinding` snapshot.
      def initialize(
        @fingerprint : String,
        @rule_name : String,
        @tenant_id : String,
        @state : AlertState,
        @severity : String,
        @labels : Hash(String, String),
        @annotations : Hash(String, String),
        @value : Float64?,
        @row_count : Int64,
        @starts_at : Time,
        @updated_at : Time,
        @ends_at : Time? = nil,
        @silenced : Bool = false,
      )
      end

      # Serializes this finding as a JSON object into `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "fingerprint", @fingerprint
          json.field "rule_name", @rule_name
          json.field "tenant_id", @tenant_id
          json.field "state", @state.to_s.downcase
          json.field "severity", @severity
          json.field "labels", @labels
          json.field "annotations", @annotations
          json.field "value", @value
          json.field "row_count", @row_count
          json.field "starts_at", @starts_at.to_rfc3339
          json.field "ends_at", @ends_at.try(&.to_rfc3339)
          json.field "updated_at", @updated_at.to_rfc3339
          json.field "silenced", @silenced
        end
      end

      # Formats the finding as a Slack-compatible Incoming Webhook JSON payload.
      def to_slack_json : String
        color = case @state
                when AlertState::Resolved then "good"
                else
                  case @severity.downcase
                  when "critical", "fatal", "page" then "danger"
                  when "warning", "warn"           then "warning"
                  else                                  "#439FE0"
                  end
                end
        summary = @annotations["summary"]? || @annotations["description"]? || "#{@rule_name} (#{@state.to_s.downcase})"
        header = "[#{@state.to_s.upcase}][#{@severity.upcase}] #{@rule_name}"

        JSON.build do |json|
          json.object do
            json.field "text", "#{header}: #{summary}"
            json.field "attachments" do
              json.array do
                json.object do
                  json.field "color", color
                  json.field "title", header
                  json.field "text", summary
                  json.field "fields" do
                    json.array do
                      json.object do
                        json.field "title", "Tenant"
                        json.field "value", @tenant_id
                        json.field "short", true
                      end
                      json.object do
                        json.field "title", "Fingerprint"
                        json.field "value", @fingerprint[0, Math.min(16, @fingerprint.size)]
                        json.field "short", true
                      end
                      if v = @value
                        json.object do
                          json.field "title", "Value"
                          json.field "value", v.to_s
                          json.field "short", true
                        end
                      end
                      @labels.keys.sort.each do |k|
                        json.object do
                          json.field "title", k
                          json.field "value", @labels[k]
                          json.field "short", true
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end
      end
    end

    # Abstract destination for fired and resolved `AlertFinding` notifications.
    abstract class AlertSink
      # Delivers `finding` to this alert destination.
      abstract def send(finding : AlertFinding) : Nil
    end

    # In-process callback sink so downstream consumers can subscribe directly
    # to alert state transitions without network hops.
    class CallbackAlertSink < AlertSink
      @callback : Proc(AlertFinding, Nil)

      # Creates a `CallbackAlertSink` invoking `block` on every dispatched finding.
      def initialize(&block : AlertFinding -> Nil)
        @callback = block
      end

      # Invokes the registered callback with `finding`.
      def send(finding : AlertFinding) : Nil
        @callback.call(finding)
      end
    end

    # HTTP Webhook / Slack-compatible JSON alert sink.
    #
    # ```
    # sink = QueryFlow::Rules::WebhookAlertSink.new(
    #   "https://hooks.slack.com/services/T000/B000/XXXX",
    #   format: :slack,
    #   timeout: 5.seconds,
    # )
    # ```
    class WebhookAlertSink < AlertSink
      # Destination HTTP/HTTPS webhook URL.
      getter url : String
      # Payload format (`:webhook` for raw JSON or `:slack` for Slack Incoming Webhooks).
      getter format : Symbol
      # HTTP headers sent with each webhook POST request.
      getter headers : HTTP::Headers
      # Connection and read timeout for each HTTP POST request.
      getter timeout : Time::Span

      # Creates a `WebhookAlertSink` posting JSON payloads to `url`.
      def initialize(
        @url : String,
        @format : Symbol = :webhook,
        headers : Hash(String, String)? = nil,
        @timeout : Time::Span = 10.seconds,
      )
        @headers = HTTP::Headers{"Content-Type" => "application/json"}
        if hdrs = headers
          hdrs.each { |k, v| @headers[k] = v }
        end
      end

      # POSTs `finding` (formatted as raw JSON or Slack attachment JSON) to `#url`.
      # Raises `QueryFlow::Error` on non-2xx responses.
      def send(finding : AlertFinding) : Nil
        payload = @format == :slack ? finding.to_slack_json : finding.to_json
        uri = URI.parse(@url)
        client = HTTP::Client.new(uri)
        client.connect_timeout = @timeout
        client.read_timeout = @timeout
        begin
          path = uri.request_target
          response = client.post(path, headers: @headers, body: payload)
          unless response.success?
            raise QueryFlow::Error.new("Alert webhook #{@url} failed with HTTP #{response.status_code}")
          end
        ensure
          client.close
        end
      end
    end

    # Thread-safe appendable table holding materialized `RecordBatch`es produced
    # by `RecordingRule` evaluations. Deterministically releases off-GC buffers on `#close`.
    class MaterializedTargetTable
      include TableProvider

      # Fixed `Arrow::Schema` of batches stored in this table.
      getter schema : Arrow::Schema

      @mutex = Sync::RWLock.new
      @batches = [] of Arrow::RecordBatch
      @max_batches : Int32

      # Creates a `MaterializedTargetTable` retaining up to `max_batches` batches.
      def initialize(@schema : Arrow::Schema, @max_batches : Int32 = 1024)
      end

      # Always returns `Boundedness::Bounded`.
      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Appends `batches` (taking ownership of them) into this materialized table.
      def append(batches : Array(Arrow::RecordBatch)) : Int64
        rows = 0_i64
        @mutex.write do
          batches.each do |batch|
            if batch.empty?
              batch.release
              next
            end
            rows += batch.row_count.to_i64
            @batches << batch
            while @batches.size > @max_batches
              evicted = @batches.shift
              evicted.release
            end
          end
        end
        rows
      end

      # Returns the number of materialized `Arrow::RecordBatch`es currently retained.
      def batch_count : Int32
        @mutex.read { @batches.size }
      end

      # Builds an `ExecutionPlan` over a retained point-in-time snapshot of all stored batches.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        snapshot = @mutex.read { @batches.map(&.retain) }
        RetainedSnapshotExec.new(@schema, snapshot, projection, fetch)
      end

      # ExecutionPlan wrapping a retained snapshot of `RecordBatch`es so concurrent
      # eviction via `MaterializedTargetTable#append` cannot free buffers while a
      # scan is in flight, and all retained snapshot batches are deterministically
      # released when the stream finishes or closes.
      private class RetainedSnapshotExec < ExecutionPlan
        @inner : Physical::MemorySourceExec
        @snapshot : Array(Arrow::RecordBatch)
        @transferred = Atomic(Bool).new(false)

        # Wraps `snapshot` in a single-partition `Physical::MemorySourceExec` with optional
        # `projection` and `fetch` limits.
        def initialize(
          full_schema : Arrow::Schema,
          @snapshot : Array(Arrow::RecordBatch),
          projection : Array(Int32)?,
          fetch : Int64?,
        )
          @inner = Physical::MemorySourceExec.new(full_schema, @snapshot, projection, fetch, partitions: 1)
        end

        # Returns the projected output `Arrow::Schema` of the snapshot scan.
        def schema : Arrow::Schema
          @inner.schema
        end

        # Returns the `Boundedness` of the underlying memory source.
        def boundedness : Boundedness
          @inner.boundedness
        end

        # Returns single-partition `Partitioning::Unknown`.
        def output_partitioning : Partitioning
          Partitioning::Unknown.new(1)
        end

        # Returns table statistics from the underlying memory source, if available.
        def statistics : TableStatistics?
          @inner.statistics
        end

        # Returns the estimated row count from the underlying memory source, if available.
        def estimated_row_count : Int64?
          @inner.estimated_row_count
        end

        # Always returns an empty array because this is a leaf scan operator.
        def children : Array(ExecutionPlan)
          [] of ExecutionPlan
        end

        # Executes partition `0`, transferring ownership of the retained snapshot batches
        # to a `RetainedSnapshotStream`.
        def execute(partition : Int32, context : TaskContext) : RecordBatchStream
          raise ArgumentError.new("RetainedSnapshotExec only has 1 partition, got #{partition}") unless partition == 0
          owned_snapshot = if @transferred.swap(true)
                             # Already transferred; defensively retain again if re-executed while alive
                             @snapshot.map(&.retain)
                           else
                             @snapshot
                           end
          begin
            inner_stream = @inner.execute(0, context)
            RetainedSnapshotStream.new(inner_stream, owned_snapshot)
          rescue ex
            owned_snapshot.each(&.release)
            raise ex
          end
        end

        # Writes the underlying memory source description to `io`.
        def describe(io : IO, indent : Int32 = 0) : Nil
          @inner.describe(io, indent)
        end

        # Releases any retained snapshot batches if `#execute` was never invoked.
        def finalize : Nil
          unless @transferred.swap(true)
            @snapshot.each(&.release)
            @snapshot.clear
          end
        end
      end

      # `RecordBatchStream` wrapper that deterministically releases retained snapshot
      # batches when the underlying stream ends, raises, or is closed.
      private class RetainedSnapshotStream < RecordBatchStream
        @inner : RecordBatchStream
        @snapshot : Array(Arrow::RecordBatch)
        @closed = Atomic(Bool).new(false)

        # Creates a `RetainedSnapshotStream` owning `snapshot` for the lifetime of `inner`.
        def initialize(@inner : RecordBatchStream, @snapshot : Array(Arrow::RecordBatch))
        end

        # Returns the output `Arrow::Schema` of the wrapped stream.
        def schema : Arrow::Schema
          @inner.schema
        end

        # Pulls the next `StreamMessage`, closing and releasing the snapshot on `EndOfStream` or error.
        def next_message : StreamMessage
          return EndOfStream.new if @closed.get
          msg = @inner.next_message
          if msg.is_a?(EndOfStream)
            close
          end
          msg
        rescue ex
          close
          raise ex
        end

        # Idempotently closes the wrapped stream and releases all retained snapshot batches.
        def close : Nil
          return if @closed.swap(true)
          begin
            @inner.close
          ensure
            @snapshot.each(&.release)
            @snapshot.clear
          end
        end
      end

      # Releases and clears all currently retained off-GC batches.
      def clear : Nil
        @mutex.write do
          @batches.each(&.release)
          @batches.clear
        end
      end

      # Alias for `#clear`; releases all retained off-GC batches.
      def close : Nil
        clear
      end

      # Alias for `#clear`; releases all retained off-GC batches.
      def release : Nil
        clear
      end
    end

    # Continuous Alerting & Recording Rules Engine executing against a `QueryFlow::Session`.
    #
    # Supports:
    # - `RecordingRule`: periodic SQL materialization into target tables
    # - `AlertRule`: periodic SQL evaluation with `Pending -> Firing -> Resolved`
    #   state machine (`for_duration`), fingerprint deduplication, active `Silence`
    #   suppression, and dispatch to `AlertSink`s (HTTP Webhook, Slack, in-process `on_finding`)
    #
    # ```
    # engine = QueryFlow::Rules::RulesEngine.new(session)
    # engine.on_finding { |f| puts "[#{f.state}] #{f.rule_name}" }
    # engine.add_alert_rule(
    #   QueryFlow::Rules::AlertRule.new(
    #     name: "error_spike",
    #     sql: "SELECT COUNT(*) AS errs FROM logs WHERE level = 'ERROR'",
    #     condition: QueryFlow::Rules::AlertCondition.threshold("errs", QueryFlow::Rules::ComparisonOp::GreaterThan, 5.0),
    #   )
    # )
    # engine.evaluate_all
    # engine.close
    # ```
    class RulesEngine
      # Core observability signal table names that recording rules are forbidden from overwriting.
      PROTECTED_SIGNAL_TABLES = Set{"spans", "logs", "metrics", "datapoints", "series", "resources", "scopes"}

      # `QueryFlow::Session` used to execute recording and alerting SQL queries.
      getter session : Session
      # `Arrow::MemoryPool` used for materialized batches.
      getter pool : Arrow::MemoryPool

      @mutex = Sync::RWLock.new
      @recording_rules = {} of {String, String} => RecordingRule
      @alert_rules = {} of {String, String} => AlertRule
      @silences = {} of {String, String} => Silence
      @sinks = [] of AlertSink
      @alert_states = {} of String => AlertFinding
      @rule_fingerprints = {} of {String, String} => Set(String)
      @last_recording_eval = {} of {String, String} => Time
      @last_alert_eval = {} of {String, String} => Time
      @materialized_tables = {} of {String, String} => MaterializedTargetTable
      @running = Atomic(Bool).new(false)
      @stop_channel : Channel(Nil)? = nil

      @pool : Arrow::MemoryPool

      # Creates a `RulesEngine` bound to `session`, with optional initial `sinks`,
      # an `on_finding` callback, and an explicit `pool` (defaults to `session.memory_pool`).
      def initialize(
        @session : Session,
        sinks : Array(AlertSink) = [] of AlertSink,
        on_finding : Proc(AlertFinding, Nil)? = nil,
        pool : Arrow::MemoryPool? = nil,
      )
        @pool = pool || @session.memory_pool
        sinks.each { |s| @sinks << s }
        if cb = on_finding
          @sinks << CallbackAlertSink.new { |f| cb.call(f) }
        end
      end

      # Registers an `AlertSink` to receive fired and resolved `AlertFinding` notifications.
      def add_sink(sink : AlertSink) : Nil
        @mutex.write { @sinks << sink }
      end

      # Registers an in-process callback sink receiving every dispatched `AlertFinding`.
      def on_finding(&block : AlertFinding -> Nil) : CallbackAlertSink
        sink = CallbackAlertSink.new(&block)
        add_sink(sink)
        sink
      end

      # Registers (or replaces) a `RecordingRule`. Raises `ArgumentError` if
      # `rule.target_table` is in `PROTECTED_SIGNAL_TABLES`.
      def add_recording_rule(rule : RecordingRule) : Nil
        if PROTECTED_SIGNAL_TABLES.includes?(rule.target_table.strip.downcase)
          raise ArgumentError.new("RecordingRule target_table '#{rule.target_table}' cannot overwrite core signal table")
        end
        @mutex.write { @recording_rules[{rule.tenant_id, rule.name}] = rule }
      end

      # Removes a recording rule by `name` and `tenant_id`. Returns `true` if removed.
      def remove_recording_rule(name : String, tenant_id : String = "default") : Bool
        key = {tenant_id, name}
        @mutex.write do
          @last_recording_eval.delete(key)
          !@recording_rules.delete(key).nil?
        end
      end

      # Registers (or replaces) an `AlertRule`.
      def add_alert_rule(rule : AlertRule) : Nil
        @mutex.write { @alert_rules[{rule.tenant_id, rule.name}] = rule }
      end

      # Removes an alert rule by `name` and `tenant_id`, clearing any tracked alert
      # states associated with that rule. Returns `true` if removed.
      def remove_alert_rule(name : String, tenant_id : String = "default") : Bool
        key = {tenant_id, name}
        @mutex.write do
          @last_alert_eval.delete(key)
          if fps = @rule_fingerprints.delete(key)
            fps.each { |fp| @alert_states.delete(fp) }
          end
          !@alert_rules.delete(key).nil?
        end
      end

      # Registers (or replaces) a `Silence` rule.
      def add_silence(silence : Silence) : Nil
        @mutex.write { @silences[{silence.tenant_id, silence.id}] = silence }
      end

      # Removes a silence by `id` and `tenant_id`. Returns `true` if removed.
      def remove_silence(id : String, tenant_id : String = "default") : Bool
        @mutex.write { !@silences.delete({tenant_id, id}).nil? }
      end

      # Returns registered `Silence`s, optionally filtered to `tenant_id`.
      def silences(tenant_id : String? = nil) : Array(Silence)
        @mutex.read do
          if tid = tenant_id
            @silences.values.select { |s| s.tenant_id == tid }
          else
            @silences.values
          end
        end
      end

      # Returns registered `AlertRule`s, optionally filtered to `tenant_id`.
      def alert_rules(tenant_id : String? = nil) : Array(AlertRule)
        @mutex.read do
          if tid = tenant_id
            @alert_rules.values.select { |r| r.tenant_id == tid }
          else
            @alert_rules.values
          end
        end
      end

      # Returns registered `RecordingRule`s, optionally filtered to `tenant_id`.
      def recording_rules(tenant_id : String? = nil) : Array(RecordingRule)
        @mutex.read do
          if tid = tenant_id
            @recording_rules.values.select { |r| r.tenant_id == tid }
          else
            @recording_rules.values
          end
        end
      end

      # Returns all currently `Pending` or `Firing` `AlertFinding`s, optionally filtered to `tenant_id`.
      def active_alerts(tenant_id : String? = nil) : Array(AlertFinding)
        @mutex.read do
          @alert_states.values.select do |f|
            (f.state.pending? || f.state.firing?) && (tenant_id.nil? || f.tenant_id == tenant_id)
          end
        end
      end

      # Returns all tracked `AlertFinding` states (including `Resolved`), optionally filtered to `tenant_id`.
      def all_alert_states(tenant_id : String? = nil) : Array(AlertFinding)
        @mutex.read do
          if tid = tenant_id
            @alert_states.values.select { |f| f.tenant_id == tid }
          else
            @alert_states.values
          end
        end
      end

      # Looks up the `MaterializedTargetTable` created for `target_table` and `tenant_id`, or `nil`.
      def materialized_table(target_table : String, tenant_id : String = "default") : MaterializedTargetTable?
        @mutex.read { @materialized_tables[{tenant_id, target_table}]? }
      end

      # Returns the latest `AlertFinding` state tracked for `fingerprint`, or `nil`.
      def alert_state(fingerprint : String) : AlertFinding?
        @mutex.read { @alert_states[fingerprint]? }
      end

      # Returns `true` if the background scheduler fiber is currently running.
      def running? : Bool
        @running.get
      end

      # Starts the background scheduler loop evaluating rules whenever their
      # configured `interval` elapses.
      def start(tick_interval : Time::Span = 1.second) : Nil
        return if @running.swap(true)
        stop_ch = Channel(Nil).new(1)
        @stop_channel = stop_ch

        spawn do
          begin
            while @running.get
              evaluate_due(Time.utc)
              select
              when stop_ch.receive?
                break
              when timeout(tick_interval)
              end
            end
          ensure
            @running.set(false)
          end
        end
      end

      # Stops the background scheduler loop cleanly.
      def stop : Nil
        return unless @running.swap(false)
        if ch = @stop_channel
          @stop_channel = nil
          ch.close
        end
      end

      # Stops the scheduler and releases all off-GC batches owned by materialized target tables.
      def close : Nil
        stop
        @mutex.write do
          @materialized_tables.each_value(&.close)
          @materialized_tables.clear
        end
      end

      # Evaluates every enabled rule whose `interval` has elapsed since its last run.
      def evaluate_due(at : Time = Time.utc) : Nil
        rec_rules = @mutex.read do
          @recording_rules.values.select do |r|
            next false unless r.enabled?
            last = @last_recording_eval[{r.tenant_id, r.name}]?
            last.nil? || (at - last) >= r.interval
          end
        end

        rec_rules.each do |rule|
          evaluate_recording_rule(rule, at)
        end

        al_rules = @mutex.read do
          @alert_rules.values.select do |r|
            next false unless r.enabled?
            last = @last_alert_eval[{r.tenant_id, r.name}]?
            last.nil? || (at - last) >= r.interval
          end
        end

        al_rules.each do |rule|
          evaluate_alert_rule(rule, at)
        end
      end

      # Evaluates all enabled recording and alerting rules immediately.
      def evaluate_all(at : Time = Time.utc) : Nil
        rec_rules = @mutex.read { @recording_rules.values.select(&.enabled?) }
        rec_rules.each { |r| evaluate_recording_rule(r, at) }

        al_rules = @mutex.read { @alert_rules.values.select(&.enabled?) }
        al_rules.each { |r| evaluate_alert_rule(r, at) }
      end

      # Evaluates a single `RecordingRule`, materializing and appending the SQL
      # result batches into `rule.target_table`. Returns the number of rows appended.
      def evaluate_recording_rule(rule : RecordingRule, at : Time = Time.utc) : Int64
        if PROTECTED_SIGNAL_TABLES.includes?(rule.target_table.strip.downcase)
          raise ArgumentError.new("RecordingRule target_table '#{rule.target_table}' cannot overwrite core signal table")
        end

        batches = @session.collect(@session.sql(rule.sql))
        @mutex.write { @last_recording_eval[{rule.tenant_id, rule.name}] = at }

        if batches.empty?
          return 0_i64
        end

        table_key = {rule.tenant_id, rule.target_table}
        registered_name = rule.tenant_id == "default" ? rule.target_table : "#{rule.tenant_id}__#{rule.target_table}"
        schema = batches[0].schema
        target = @mutex.read { @materialized_tables[table_key]? } || @mutex.write do
          existing = @materialized_tables[table_key]?
          unless existing
            existing = MaterializedTargetTable.new(schema)
            @materialized_tables[table_key] = existing
            @session.register_table(registered_name, existing)
          end
          existing
        end

        target.append(batches)
      end

      # Evaluates a single `AlertRule` at timestamp `at`, updating the per-fingerprint
      # `Pending -> Firing -> Resolved` state machine, applying active silences, and
      # dispatching transition notifications to all registered `AlertSink`s.
      #
      # Returns all alert findings currently in `Pending`, `Firing`, or newly `Resolved`
      # state for this rule.
      def evaluate_alert_rule(rule : AlertRule, at : Time = Time.utc) : Array(AlertFinding)
        rows = execute_sql_rows(rule.sql)
        rule_key = {rule.tenant_id, rule.name}
        @mutex.write { @last_alert_eval[rule_key] = at }

        matched_rows = [] of {Hash(String, JSON::Any), Float64?}
        rows.each do |row|
          ok, val = rule.condition.matches_row?(row)
          matched_rows << {row, val} if ok
        end

        min_rows = rule.condition.min_rows
        triggered_entries = {} of String => {Hash(String, String), Float64?, Int64}

        if min_rows && rule.condition.value_column.nil? && rule.group_by_columns.empty?
          if matched_rows.size.to_i64 >= min_rows
            labels = build_labels(rule, nil)
            fp = compute_fingerprint(rule.tenant_id, rule.name, labels)
            triggered_entries[fp] = {labels, matched_rows.size.to_f64, matched_rows.size.to_i64}
          end
        elsif !min_rows || matched_rows.size.to_i64 >= min_rows
          if rule.group_by_columns.empty? && matched_rows.size > 1 && rule.condition.value_column.nil?
            labels = build_labels(rule, nil)
            fp = compute_fingerprint(rule.tenant_id, rule.name, labels)
            triggered_entries[fp] = {labels, matched_rows.size.to_f64, matched_rows.size.to_i64}
          else
            matched_rows.each do |(row, val)|
              labels = build_labels(rule, row)
              fp = compute_fingerprint(rule.tenant_id, rule.name, labels)
              if existing = triggered_entries[fp]?
                # Deduplicate identical fingerprint within the same evaluation pass
                triggered_entries[fp] = {labels, val || existing[1], existing[2] + 1_i64}
              else
                triggered_entries[fp] = {labels, val, 1_i64}
              end
            end
          end
        end

        to_notify = [] of AlertFinding
        rule_results = [] of AlertFinding

        @mutex.write do
          known_fps = @rule_fingerprints[rule_key] ||= Set(String).new

          # 1. Process currently triggered fingerprints
          triggered_entries.each do |fp, (labels, val, row_cnt)|
            known_fps.add(fp)
            silenced = silenced_unlocked?(rule.tenant_id, labels, at)
            prev = @alert_states[fp]?

            finding = if prev.nil? || prev.state.inactive? || prev.state.resolved?
                        if rule.for_duration <= Time::Span.zero
                          f = AlertFinding.new(
                            fingerprint: fp,
                            rule_name: rule.name,
                            tenant_id: rule.tenant_id,
                            state: AlertState::Firing,
                            severity: rule.severity,
                            labels: labels,
                            annotations: rule.annotations.dup,
                            value: val,
                            row_count: row_cnt,
                            starts_at: at,
                            updated_at: at,
                            ends_at: nil,
                            silenced: silenced,
                          )
                          to_notify << f unless silenced
                          f
                        else
                          AlertFinding.new(
                            fingerprint: fp,
                            rule_name: rule.name,
                            tenant_id: rule.tenant_id,
                            state: AlertState::Pending,
                            severity: rule.severity,
                            labels: labels,
                            annotations: rule.annotations.dup,
                            value: val,
                            row_count: row_cnt,
                            starts_at: at,
                            updated_at: at,
                            ends_at: nil,
                            silenced: silenced,
                          )
                        end
                      elsif prev.state.pending?
                        if (at - prev.starts_at) >= rule.for_duration
                          f = AlertFinding.new(
                            fingerprint: fp,
                            rule_name: rule.name,
                            tenant_id: rule.tenant_id,
                            state: AlertState::Firing,
                            severity: rule.severity,
                            labels: labels,
                            annotations: rule.annotations.dup,
                            value: val,
                            row_count: row_cnt,
                            starts_at: prev.starts_at,
                            updated_at: at,
                            ends_at: nil,
                            silenced: silenced,
                          )
                          to_notify << f unless silenced
                          f
                        else
                          AlertFinding.new(
                            fingerprint: fp,
                            rule_name: rule.name,
                            tenant_id: rule.tenant_id,
                            state: AlertState::Pending,
                            severity: rule.severity,
                            labels: labels,
                            annotations: rule.annotations.dup,
                            value: val,
                            row_count: row_cnt,
                            starts_at: prev.starts_at,
                            updated_at: at,
                            ends_at: nil,
                            silenced: silenced,
                          )
                        end
                      else
                        # Already Firing: deduplicated (do NOT re-notify on every tick)
                        AlertFinding.new(
                          fingerprint: fp,
                          rule_name: rule.name,
                          tenant_id: rule.tenant_id,
                          state: AlertState::Firing,
                          severity: rule.severity,
                          labels: labels,
                          annotations: rule.annotations.dup,
                          value: val,
                          row_count: row_cnt,
                          starts_at: prev.starts_at,
                          updated_at: at,
                          ends_at: nil,
                          silenced: silenced,
                        )
                      end

            @alert_states[fp] = finding
            rule_results << finding
          end

          # 2. Resolve any previously active fingerprints that are no longer triggered
          resolved_fps = [] of String
          known_fps.each do |fp|
            next if triggered_entries.has_key?(fp)
            prev = @alert_states[fp]?
            next unless prev

            if prev.state.firing?
              silenced = silenced_unlocked?(prev.tenant_id, prev.labels, at)
              resolved = AlertFinding.new(
                fingerprint: fp,
                rule_name: rule.name,
                tenant_id: rule.tenant_id,
                state: AlertState::Resolved,
                severity: rule.severity,
                labels: prev.labels.dup,
                annotations: rule.annotations.dup,
                value: nil,
                row_count: 0_i64,
                starts_at: prev.starts_at,
                updated_at: at,
                ends_at: at,
                silenced: silenced,
              )
              @alert_states[fp] = resolved
              to_notify << resolved unless silenced
              rule_results << resolved
              resolved_fps << fp
            elsif prev.state.pending?
              # Pending cleared before `for_duration` elapsed -> silently return to Inactive
              @alert_states.delete(fp)
              resolved_fps << fp
            end
          end

          resolved_fps.each { |fp| known_fps.delete(fp) }
        end

        sinks = @mutex.read { @sinks.dup }
        to_notify.each do |finding|
          sinks.each do |sink|
            sink.send(finding)
          end
        end

        rule_results
      end

      # Computes a deterministic SHA-256 fingerprint for deduplication across evaluations.
      def compute_fingerprint(tenant_id : String, rule_name : String, labels : Hash(String, String)) : String
        digest = Digest::SHA256.new
        digest.update(tenant_id)
        digest.update("\0")
        digest.update(rule_name)
        labels.keys.sort.each do |k|
          digest.update("\0")
          digest.update(k)
          digest.update("=")
          digest.update(labels[k])
        end
        digest.final.hexstring
      end

      # Returns `true` if any active silence for `tenant_id` matches `labels` at `at` (caller holds `@mutex`).
      private def silenced_unlocked?(tenant_id : String, labels : Hash(String, String), at : Time) : Bool
        @silences.each_value do |s|
          next unless s.tenant_id == tenant_id
          return true if s.matches?(labels, at)
        end
        false
      end

      # Builds the merged label map for an alert finding from `rule` defaults and `group_by_columns` in `row`.
      private def build_labels(rule : AlertRule, row : Hash(String, JSON::Any)?) : Hash(String, String)
        labels = rule.labels.dup
        labels["alertname"] ||= rule.name
        labels["severity"] ||= rule.severity
        labels["tenant_id"] ||= rule.tenant_id
        if r = row
          rule.group_by_columns.each do |col|
            if v = r[col]?
              labels[col] = json_any_to_string(v)
            end
          end
        end
        labels
      end

      # Executes `sql` on `@session`, decodes all result rows into `JSON::Any` hashes,
      # and deterministically releases the materialized `Arrow::RecordBatch`es.
      private def execute_sql_rows(sql : String) : Array(Hash(String, JSON::Any))
        batches = @session.collect(@session.sql(sql))
        rows = [] of Hash(String, JSON::Any)
        begin
          batches.each do |batch|
            schema = batch.schema
            each_logical_row(batch) do |r|
              row = {} of String => JSON::Any
              schema.fields.each_with_index do |field, c_idx|
                row[field.name] = read_cell(batch[c_idx], r)
              end
              rows << row
            end
          end
        ensure
          batches.each(&.release)
        end
        rows
      end

      # Yields every logical row index in `batch`, honoring any active selection vector.
      private def each_logical_row(batch : Arrow::RecordBatch, & : Int32 ->) : Nil
        if sel = batch.selection
          sel_ptr = sel.indices_ptr
          sel.length.times { |k| yield sel_ptr[k].to_i32 }
        else
          batch.physical_row_count.times { |r| yield r }
        end
      end

      # Reads a single cell at row `r` from `col` and wraps it as a `JSON::Any`.
      private def read_cell(col : Arrow::ColumnArray, r : Int32) : JSON::Any
        return JSON::Any.new(nil) if col.null?(r)
        case col
        when Arrow::Int8Array    then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::Int16Array   then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::Int32Array   then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::Int64Array   then JSON::Any.new(col.raw_value(r))
        when Arrow::UInt8Array   then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::UInt16Array  then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::UInt32Array  then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::UInt64Array  then JSON::Any.new(col.raw_value(r).to_i64)
        when Arrow::Float32Array then JSON::Any.new(col.raw_value(r).to_f64)
        when Arrow::Float64Array then JSON::Any.new(col.raw_value(r))
        when Arrow::BooleanArray then JSON::Any.new(col.raw_value(r))
        when Arrow::Utf8ViewArray
          JSON::Any.new(String.new(col.raw_bytes(r)))
        when Arrow::ConstantArray
          read_cell(col.value, 0)
        else
          JSON::Any.new(col.to_s)
        end
      end

      # Converts a decoded `JSON::Any` cell value into a label string representation.
      private def json_any_to_string(any : JSON::Any) : String
        case raw = any.raw
        when String  then raw
        when Nil     then ""
        when Int64   then raw.to_s
        when Float64 then raw.to_s
        when Bool    then raw.to_s
        else              any.to_json
        end
      end
    end
  end
end
