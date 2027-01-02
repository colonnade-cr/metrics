require "deque"
require "digest/sha256"
require "file_utils"
require "json"
require "sync"
require "./fast_sha256"

module QueryFlow
  # Tamper-evident hash-chained security audit logging and durable JSONL sinks.
  module Security
    # JSON converter preserving UTC RFC3339 microsecond timestamps so
    # tamper-evident audit hashes verify identically before and after JSONL round-trips.
    module AuditTimestampConverter
      # Parses an RFC 3339 timestamp string from `pull` into UTC `Time`.
      def self.from_json(pull : JSON::PullParser) : Time
        Time::Format::RFC_3339.parse(pull.read_string).to_utc
      end

      # Serializes `value` as a UTC RFC 3339 string with 6 fractional microsecond digits.
      def self.to_json(value : Time, json : JSON::Builder) : Nil
        json.string(value.to_utc.to_rfc3339(fraction_digits: 6))
      end
    end

    # Single immutable, hash-chained security audit event.
    struct AuditEntry
      include JSON::Serializable

      # Monotonically increasing sequence number within the audit log.
      getter seq : Int64
      # UTC event timestamp truncated to microsecond precision.
      @[JSON::Field(converter: QueryFlow::Security::AuditTimestampConverter)]
      getter timestamp : Time
      # Audited operation name (for example, `"tenant.create"` or `"key.rotate"`).
      getter action : String
      # Principal that initiated the action.
      getter actor : String
      # Tenant associated with the audited event.
      getter tenant_id : String
      # Target resource identifier affected by the action.
      getter resource : String
      # Outcome status string (for example, `"success"` or `"denied"`).
      getter outcome : String
      # Additional structured key-value metadata included in the canonical hash.
      getter details : Hash(String, String)
      # SHA-256 hex hash of the preceding audit entry (`AuditLog::GENESIS_HASH` for entry 1).
      getter prev_hash : String
      # SHA-256 hex digest of this entry's canonical payload and `#prev_hash`.
      getter entry_hash : String

      # Creates an `AuditEntry` with all fields and precomputed hash-chain links.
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
      # Persists or forwards a single JSON-encoded `AuditEntry` line.
      abstract def write_entry(json_line : String) : Nil
    end

    # Durable append-only JSONL file sink with per-entry flush.
    class FileAuditSink < AuditSink
      # Filesystem path of the append-only JSONL audit file.
      getter path : String

      @mutex = Sync::Mutex.new
      @file : File?

      # Opens (or creates, along with parent directories) the JSONL audit log at `path`.
      def initialize(@path : String)
        dir = File.dirname(@path)
        FileUtils.mkdir_p(dir) unless dir.empty? || dir == "."
        @file = File.open(@path, "a")
      end

      # Appends `json_line` to the underlying file and flushes immediately.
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

      # Closes the underlying file handle if currently open.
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

      # Creates a `CallbackAuditSink` invoking `callback` for each audit line.
      def initialize(@callback : Proc(String, Nil))
      end

      # Creates a `CallbackAuditSink` invoking `block` for each audit line.
      def initialize(&block : String -> Nil)
        @callback = block
      end

      # Invokes the registered callback with `json_line`.
      def write_entry(json_line : String) : Nil
        @callback.call(json_line)
      end
    end

    # Thread-safe, tamper-evident security audit log maintaining a monotonic
    # sequence number, SHA-256 hash chain, bounded in-memory ring buffer, and
    # optional durable `AuditSink`.
    #
    # ```
    # log = QueryFlow::Security::AuditLog.new
    # log.record(action: "key.create", actor: "admin", tenant_id: "acme", resource: "apikey:1")
    # entries = log.recent(10)
    # QueryFlow::Security::AuditLog.verify_chain(entries) # => true
    # ```
    class AuditLog
      # Initial `prev_hash` value (64 hex zeros) used before the first audit entry.
      GENESIS_HASH = "0" * 64

      # Maximum number of entries retained in the in-memory ring buffer.
      getter max_memory_entries : Int32
      # Optional durable `AuditSink` receiving every recorded entry as JSONL.
      getter sink : AuditSink?

      @mutex = Sync::Mutex.new
      @seq : Int64
      @last_hash : String
      @entries = Deque(AuditEntry).new

      # Creates an `AuditLog` with an optional durable `sink`, bounded in-memory
      # buffer size `max_memory_entries`, and optional chain continuation state
      # (`initial_seq` and `initial_prev_hash`).
      def initialize(
        @sink : AuditSink? = nil,
        @max_memory_entries : Int32 = 10_000,
        initial_seq : Int64 = 0_i64,
        initial_prev_hash : String = GENESIS_HASH,
      )
        @seq = initial_seq
        @last_hash = initial_prev_hash
      end

      # Returns the most recently assigned monotonic sequence number.
      def sequence : Int64
        @mutex.synchronize { @seq }
      end

      # Returns the SHA-256 hex hash of the most recently recorded entry
      # (or `GENESIS_HASH` if no entries have been recorded).
      def last_hash : String
        @mutex.synchronize { @last_hash }
      end

      # Returns the number of entries currently held in the in-memory ring buffer.
      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      # Appends a new hash-chained `AuditEntry`, persists it to `#sink` if
      # configured, and returns the immutable entry.
      def record(
        action : String,
        actor : String,
        tenant_id : String,
        resource : String = "",
        outcome : String = "success",
        details : Hash(String, String) = {} of String => String,
        timestamp : Time = Time.utc,
      ) : AuditEntry
        ts_utc = truncate_to_micros(timestamp)
        details_copy = details.empty? ? Hash(String, String).new : details.dup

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
          if tenant_id.nil? && action.nil?
            total = @entries.size
            count = total < limit ? total : limit
            start = total - count
            result = Array(AuditEntry).new(count)
            i = start
            while i < total
              result << @entries[i]
              i += 1
            end
            return result
          end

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
      #
      # ```
      # log = QueryFlow::Security::AuditLog.new
      # log.record(action: "tenant.create", actor: "admin", tenant_id: "acme")
      # QueryFlow::Security::AuditLog.verify_chain(log.recent(10)) # => true
      # ```
      def self.verify_chain(
        entries : Array(AuditEntry),
        initial_prev_hash : String = GENESIS_HASH,
      ) : Bool
        return true if entries.empty?

        expected_prev = initial_prev_hash
        prev_seq : Int64? = nil
        hex_buf = uninitialized UInt8[64]

        entries.each do |entry|
          if ps = prev_seq
            return false unless entry.seq == ps + 1_i64
          end
          return false unless entry.prev_hash == expected_prev
          return false unless entry.entry_hash.bytesize == 64

          digest = compute_hash_digest(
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
          encode_hex_64(digest, hex_buf.to_unsafe)
          return false unless Slice.new(hex_buf.to_unsafe, 64) == entry.entry_hash.to_slice

          expected_prev = entry.entry_hash
          prev_seq = entry.seq
        end

        true
      end

      # Lowercase hexadecimal digit lookup table for fast SHA-256 hex encoding.
      private HEX_LOWER = "0123456789abcdef".to_slice
      # Two-digit decimal lookup table (`"00"`..`"99"`) for zero-allocation RFC 3339 formatting.
      private TWO_DIGITS = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899".to_slice

      # Stack-allocated buffered SHA-256 writer that streams canonical JSON directly into
      # OpenSSL SHA256_CTX with zero heap allocations.
      private struct StackSha256Writer
        @ctx : LibCrypto::MetricsSHA256Ctx
        @buf : StaticArray(UInt8, 512)
        @pos : Int32

        # Initializes a fresh stack-allocated SHA-256 hashing context and 512-byte buffer.
        def initialize
          @ctx = uninitialized LibCrypto::MetricsSHA256Ctx
          @buf = uninitialized UInt8[512]
          @pos = 0
          LibCrypto.metrics_sha256_init(pointerof(@ctx))
        end

        # Flushes any buffered bytes into the OpenSSL SHA-256 context.
        @[AlwaysInline]
        def flush : Nil
          if @pos > 0
            LibCrypto.metrics_sha256_update(pointerof(@ctx), @buf.to_unsafe, @pos)
            @pos = 0
          end
        end

        # Appends a single byte `b` to the buffer, flushing first if full.
        @[AlwaysInline]
        def write_byte(b : UInt8) : Nil
          flush if @pos == 512
          @buf.to_unsafe[@pos] = b
          @pos += 1
        end

        # Appends `len` bytes from `ptr` into the buffer or directly into the SHA-256 context.
        @[AlwaysInline]
        def write_bytes(ptr : Pointer(UInt8), len : Int32) : Nil
          return if len <= 0
          if @pos + len <= 512
            (@buf.to_unsafe + @pos).copy_from(ptr, len)
            @pos += len
          else
            flush
            if len >= 512
              LibCrypto.metrics_sha256_update(pointerof(@ctx), ptr, len)
            else
              @buf.to_unsafe.copy_from(ptr, len)
              @pos = len
            end
          end
        end

        # Writes the raw UTF-8 bytes of `str` without JSON escaping.
        @[AlwaysInline]
        def write_raw(str : String) : Nil
          write_bytes(str.to_unsafe, str.bytesize)
        end

        # Formats `value` as base-10 ASCII digits directly into the buffer.
        def write_int64(value : Int64) : Nil
          if value == 0_i64
            write_byte('0'.ord.to_u8)
            return
          end
          tmp = uninitialized UInt8[24]
          tptr = tmp.to_unsafe
          pos = 0
          u : UInt64
          if value < 0_i64
            write_byte('-'.ord.to_u8)
            u = 0_u64 &- value.to_u64!
          else
            u = value.to_u64!
          end
          while u > 0_u64
            tptr[pos] = ('0'.ord.to_u8 + (u % 10_u64).to_u8)
            u //= 10_u64
            pos += 1
          end
          flush if @pos + pos > 512
          bptr = @buf.to_unsafe
          while pos > 0
            pos -= 1
            bptr[@pos] = tptr[pos]
            @pos += 1
          end
        end

        # Writes a JSON-escaped string (with enclosing double quotes) matching `JSON::Builder`.
        def write_json_string(str : String) : Nil
          write_byte('"'.ord.to_u8)
          ptr = str.to_unsafe
          len = str.bytesize
          start = 0
          i = 0
          hex_ptr = HEX_LOWER.to_unsafe
          while i < len
            b = ptr[i]
            if b == '"'.ord.to_u8 || b == '\\'.ord.to_u8 || b < 0x20_u8
              write_bytes(ptr + start, i - start) if i > start
              case b
              when '"'.ord.to_u8  then write_raw(%(\\"))
              when '\\'.ord.to_u8 then write_raw(%(\\\\))
              when '\b'.ord.to_u8 then write_raw(%(\\b))
              when '\f'.ord.to_u8 then write_raw(%(\\f))
              when '\n'.ord.to_u8 then write_raw(%(\\n))
              when '\r'.ord.to_u8 then write_raw(%(\\r))
              when '\t'.ord.to_u8 then write_raw(%(\\t))
              else
                write_raw("\\u00")
                write_byte(hex_ptr[b >> 4])
                write_byte(hex_ptr[b & 0x0f_u8])
              end
              start = i + 1
            end
            i += 1
          end
          write_bytes(ptr + start, len - start) if start < len
          write_byte('"'.ord.to_u8)
        end

        # Formats `timestamp.to_utc.to_rfc3339(fraction_digits: 6)` directly into 27 ASCII bytes
        # without heap allocation for standard UTC dates (1970-01-01..9999-12-31).
        def write_rfc3339_micros(timestamp : Time) : Nil
          ts_utc = timestamp.utc? ? timestamp : timestamp.to_utc
          unix_secs = ts_utc.to_unix
          if unix_secs >= 0_i64 && unix_secs < 253_402_300_800_i64
            # Hinnant civil-from-days algorithm
            z = (unix_secs // 86_400_i64) + 719_468_i64
            era = z // 146_097_i64
            doe = z - era * 146_097_i64
            yoe = (doe - doe // 1460_i64 + doe // 36_524_i64 - doe // 146_096_i64) // 365_i64
            y = (yoe + era * 400_i64).to_i32
            doy = doe - (365_i64 * yoe + yoe // 4_i64 - yoe // 100_i64)
            mp = (5_i64 * doy + 2_i64) // 153_i64
            d = (doy - (153_i64 * mp + 2_i64) // 5_i64 + 1_i64).to_i32
            m = (mp < 10_i64 ? mp + 3_i64 : mp - 9_i64).to_i32
            y += 1 if m <= 2

            sec_of_day = (unix_secs % 86_400_i64).to_i32
            hour = sec_of_day // 3600
            rem = sec_of_day - hour * 3600
            minute = rem // 60
            second = rem - minute * 60
            micros = ts_utc.nanosecond // 1_000

            flush if @pos + 29 > 512
            b = @buf.to_unsafe + @pos
            td = TWO_DIGITS.to_unsafe

            b[0] = '"'.ord.to_u8
            yh = (y // 100) << 1
            yl = (y % 100) << 1
            b[1] = td[yh]
            b[2] = td[yh + 1]
            b[3] = td[yl]
            b[4] = td[yl + 1]
            b[5] = '-'.ord.to_u8
            mi = m << 1
            b[6] = td[mi]
            b[7] = td[mi + 1]
            b[8] = '-'.ord.to_u8
            di = d << 1
            b[9] = td[di]
            b[10] = td[di + 1]
            b[11] = 'T'.ord.to_u8
            hi = hour << 1
            b[12] = td[hi]
            b[13] = td[hi + 1]
            b[14] = ':'.ord.to_u8
            mni = minute << 1
            b[15] = td[mni]
            b[16] = td[mni + 1]
            b[17] = ':'.ord.to_u8
            si = second << 1
            b[18] = td[si]
            b[19] = td[si + 1]
            b[20] = '.'.ord.to_u8
            u_hi = (micros // 10_000) << 1
            u_mid = ((micros // 100) % 100) << 1
            u_lo = (micros % 100) << 1
            b[21] = td[u_hi]
            b[22] = td[u_hi + 1]
            b[23] = td[u_mid]
            b[24] = td[u_mid + 1]
            b[25] = td[u_lo]
            b[26] = td[u_lo + 1]
            b[27] = 'Z'.ord.to_u8
            b[28] = '"'.ord.to_u8
            @pos += 29
          else
            write_json_string(ts_utc.to_rfc3339(fraction_digits: 6))
          end
        end

        # Flushes remaining buffered bytes and finalizes the 32-byte SHA-256 digest.
        def final_digest : StaticArray(UInt8, 32)
          flush
          out_digest = uninitialized UInt8[32]
          LibCrypto.metrics_sha256_final(out_digest.to_unsafe, pointerof(@ctx))
          out_digest
        end
      end

      # Encodes a 32-byte SHA-256 `digest` as 64 lowercase ASCII hex bytes into `dest`.
      @[AlwaysInline]
      private def self.encode_hex_64(digest : StaticArray(UInt8, 32), dest : Pointer(UInt8)) : Nil
        hex_ptr = HEX_LOWER.to_unsafe
        d_ptr = digest.to_unsafe
        i = 0
        while i < 32
          b = d_ptr[i]
          dest[i << 1] = hex_ptr[b >> 4]
          dest[(i << 1) | 1] = hex_ptr[b & 0x0f_u8]
          i += 1
        end
      end

      # Streams canonical JSON for an audit entry into `StackSha256Writer` and returns the raw 32-byte digest.
      private def self.compute_hash_digest(
        prev_hash : String,
        seq : Int64,
        timestamp : Time,
        action : String,
        actor : String,
        tenant_id : String,
        resource : String,
        outcome : String,
        details : Hash(String, String),
      ) : StaticArray(UInt8, 32)
        w = StackSha256Writer.new
        w.write_raw(%({"prev_hash":))
        w.write_json_string(prev_hash)
        w.write_raw(%(,"seq":))
        w.write_int64(seq)
        w.write_raw(%(,"timestamp":))
        w.write_rfc3339_micros(timestamp)
        w.write_raw(%(,"action":))
        w.write_json_string(action)
        w.write_raw(%(,"actor":))
        w.write_json_string(actor)
        w.write_raw(%(,"tenant_id":))
        w.write_json_string(tenant_id)
        w.write_raw(%(,"resource":))
        w.write_json_string(resource)
        w.write_raw(%(,"outcome":))
        w.write_json_string(outcome)
        w.write_raw(%(,"details":{))

        case details.size
        when 0
          # empty object
        when 1
          details.each do |k, v|
            w.write_json_string(k)
            w.write_byte(':'.ord.to_u8)
            w.write_json_string(v)
          end
        else
          sorted_keys = details.keys.sort!
          first = true
          sorted_keys.each do |k|
            w.write_byte(','.ord.to_u8) unless first
            first = false
            w.write_json_string(k)
            w.write_byte(':'.ord.to_u8)
            w.write_json_string(details[k])
          end
        end

        w.write_raw("}}")
        w.final_digest
      end

      # Computes the canonical 64-character lowercase SHA-256 hex digest for an
      # audit entry payload chained onto `prev_hash`.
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
        digest = compute_hash_digest(
          prev_hash: prev_hash,
          seq: seq,
          timestamp: timestamp,
          action: action,
          actor: actor,
          tenant_id: tenant_id,
          resource: resource,
          outcome: outcome,
          details: details,
        )
        String.new(64) do |buf|
          encode_hex_64(digest, buf)
          {64, 64}
        end
      end

      # Converts `ts` to UTC and truncates sub-microsecond nanoseconds for canonical hashing.
      private def truncate_to_micros(ts : Time) : Time
        ts_utc = ts.utc? ? ts : ts.to_utc
        rem = ts_utc.nanosecond % 1_000
        rem == 0 ? ts_utc : ts_utc - rem.nanoseconds
      end
    end
  end
end
