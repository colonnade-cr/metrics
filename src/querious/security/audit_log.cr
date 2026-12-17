require "deque"
require "digest/sha256"
require "file_utils"
require "json"

module Querious
  module Security
    # JSON converter preserving UTC RFC3339 microsecond timestamps so
    # tamper-evident audit hashes verify identically before and after JSONL round-trips.
    module AuditTimestampConverter
      def self.from_json(pull : JSON::PullParser) : Time
        Time::Format::RFC_3339.parse(pull.read_string).to_utc
      end

      def self.to_json(value : Time, json : JSON::Builder) : Nil
        json.string(value.to_utc.to_rfc3339(fraction_digits: 6))
      end
    end

    # Single immutable, hash-chained security audit event.
    struct AuditEntry
      include JSON::Serializable

      getter seq : Int64
      @[JSON::Field(converter: Querious::Security::AuditTimestampConverter)]
      getter timestamp : Time
      getter action : String
      getter actor : String
      getter tenant_id : String
      getter resource : String
      getter outcome : String
      getter details : Hash(String, String)
      getter prev_hash : String
      getter entry_hash : String

      def initialize(
        @seq : Int64,
        @timestamp : Time,
        @action : String,
        @actor : String,
        @tenant_id : String,
        @resource : String,
        @outcome : String,
        @details : Hash(String, String),
        @prev_hash : String,
        @entry_hash : String,
      )
      end
    end

    # Pluggable sink receiving serialized JSONL audit log lines.
    abstract class AuditSink
      abstract def write_entry(json_line : String) : Nil
    end

    # Durable append-only JSONL file sink with per-entry flush.
    class FileAuditSink < AuditSink
      getter path : String

      @mutex = Mutex.new
      @file : File?

      def initialize(@path : String)
        dir = File.dirname(@path)
        FileUtils.mkdir_p(dir) unless dir.empty? || dir == "."
        @file = File.open(@path, "a")
      end

      def write_entry(json_line : String) : Nil
        @mutex.synchronize do
          file = @file
          if file.nil? || file.closed?
            file = File.open(@path, "a")
            @file = file
          end
          file.puts(json_line)
          file.flush
        end
      end

      def close : Nil
        @mutex.synchronize do
          if file = @file
            file.close unless file.closed?
            @file = nil
          end
        end
      end
    end

    # Forwarding sink delegating each JSONL audit line to a user callback
    # (e.g., ObjectStore batch uploader or SIEM forwarder).
    class CallbackAuditSink < AuditSink
      @callback : Proc(String, Nil)

      def initialize(@callback : Proc(String, Nil))
      end

      def initialize(&block : String -> Nil)
        @callback = block
      end

      def write_entry(json_line : String) : Nil
        @callback.call(json_line)
      end
    end

    # Thread-safe, tamper-evident security audit log maintaining a monotonic
    # sequence number, SHA-256 hash chain, bounded in-memory ring buffer, and
    # optional durable `AuditSink`.
    class AuditLog
      GENESIS_HASH = "0" * 64

      getter max_memory_entries : Int32
      getter sink : AuditSink?

      @mutex = Mutex.new
      @seq : Int64
      @last_hash : String
      @entries = Deque(AuditEntry).new

      def initialize(
        @sink : AuditSink? = nil,
        @max_memory_entries : Int32 = 10_000,
        initial_seq : Int64 = 0_i64,
        initial_prev_hash : String = GENESIS_HASH,
      )
        @seq = initial_seq
        @last_hash = initial_prev_hash
      end

      def sequence : Int64
        @mutex.synchronize { @seq }
      end

      def last_hash : String
        @mutex.synchronize { @last_hash }
      end

      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      def record(
        action : String,
        actor : String,
        tenant_id : String,
        resource : String = "",
        outcome : String = "success",
        details : Hash(String, String) = {} of String => String,
        timestamp : Time = Time.utc,
      ) : AuditEntry
        ts_utc = truncate_to_micros(timestamp.to_utc)
        details_copy = details.dup

        entry = @mutex.synchronize do
          next_seq = @seq + 1_i64
          prev_hash = @last_hash
          entry_hash = AuditLog.compute_hash(
            prev_hash: prev_hash,
            seq: next_seq,
            timestamp: ts_utc,
            action: action,
            actor: actor,
            tenant_id: tenant_id,
            resource: resource,
            outcome: outcome,
            details: details_copy,
          )

          built = AuditEntry.new(
            seq: next_seq,
            timestamp: ts_utc,
            action: action,
            actor: actor,
            tenant_id: tenant_id,
            resource: resource,
            outcome: outcome,
            details: details_copy,
            prev_hash: prev_hash,
            entry_hash: entry_hash,
          )

          @seq = next_seq
          @last_hash = entry_hash

          if @max_memory_entries > 0
            while @entries.size >= @max_memory_entries
              @entries.shift
            end
            @entries.push(built)
          end

          if s = @sink
            s.write_entry(built.to_json)
          end

          built
        end

        entry
      end

      # Returns up to `limit` most recent matching entries in chronological (`seq` ascending) order.
      def recent(
        limit : Int32 = 100,
        tenant_id : String? = nil,
        action : String? = nil,
      ) : Array(AuditEntry)
        return [] of AuditEntry if limit <= 0

        @mutex.synchronize do
          matched = [] of AuditEntry
          @entries.each do |e|
            next if tenant_id && e.tenant_id != tenant_id
            next if action && e.action != action
            matched << e
          end

          if matched.size > limit
            matched[(matched.size - limit)..]
          else
            matched
          end
        end
      end

      # Verifies that `entries` form an unbroken SHA-256 hash chain starting at
      # `initial_prev_hash` with strictly consecutive sequence numbers and unmodified payloads.
      def self.verify_chain(
        entries : Array(AuditEntry),
        initial_prev_hash : String = GENESIS_HASH,
      ) : Bool
        return true if entries.empty?

        expected_prev = initial_prev_hash
        prev_seq : Int64? = nil

        entries.each do |entry|
          if ps = prev_seq
            return false unless entry.seq == ps + 1_i64
          end
          return false unless entry.prev_hash == expected_prev

          expected_hash = compute_hash(
            prev_hash: entry.prev_hash,
            seq: entry.seq,
            timestamp: entry.timestamp,
            action: entry.action,
            actor: entry.actor,
            tenant_id: entry.tenant_id,
            resource: entry.resource,
            outcome: entry.outcome,
            details: entry.details,
          )
          return false unless entry.entry_hash == expected_hash

          expected_prev = entry.entry_hash
          prev_seq = entry.seq
        end

        true
      end

      def self.compute_hash(
        prev_hash : String,
        seq : Int64,
        timestamp : Time,
        action : String,
        actor : String,
        tenant_id : String,
        resource : String,
        outcome : String,
        details : Hash(String, String),
      ) : String
        sorted_keys = details.keys.sort!
        canonical = JSON.build do |json|
          json.object do
            json.field "prev_hash", prev_hash
            json.field "seq", seq
            json.field "timestamp", timestamp.to_utc.to_rfc3339(fraction_digits: 6)
            json.field "action", action
            json.field "actor", actor
            json.field "tenant_id", tenant_id
            json.field "resource", resource
            json.field "outcome", outcome
            json.field "details" do
              json.object do
                sorted_keys.each do |k|
                  json.field k, details[k]
                end
              end
            end
          end
        end
        Digest::SHA256.hexdigest(canonical)
      end

      private def truncate_to_micros(ts : Time) : Time
        micro_nanos = (ts.nanosecond // 1_000) * 1_000
        Time.utc(ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, nanosecond: micro_nanos)
      end
    end
  end
end
