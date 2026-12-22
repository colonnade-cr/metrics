require "json"
require "sync"

module Querious
  module Observability
    # Severity level for structured application logs.
    enum LogLevel
      Debug
      Info
      Warn
      Error

      def label : String
        case self
        in Debug then "debug"
        in Info  then "info"
        in Warn  then "warn"
        in Error then "error"
        end
      end

      def self.parse?(value : String) : LogLevel?
        case value.strip.downcase
        when "debug"           then Debug
        when "info"            then Info
        when "warn", "warning" then Warn
        when "error", "err"    then Error
        else                        nil
        end
      end
    end

    # Output wire format for `StructuredLogger`.
    enum LogFormat
      Json
      Text

      def self.parse?(value : String) : LogFormat?
        case value.strip.downcase
        when "json" then Json
        when "text" then Text
        else             nil
        end
      end
    end

    # Thread-safe structured logger emitting single-line JSON or key=value text logs
    # with consistent service, node_id, and role metadata.
    class StructuredLogger
      alias FieldValue = String | Int64 | Float64 | Bool | Nil

      getter io : IO
      property level : LogLevel
      property format : LogFormat
      getter service : String
      getter node_id : String?
      getter role : String?

      @mutex = Sync::Mutex.new

      def initialize(
        @io : IO = STDERR,
        @level : LogLevel = LogLevel::Info,
        @format : LogFormat = LogFormat::Json,
        @service : String = "querious",
        @node_id : String? = nil,
        @role : String? = nil,
      )
      end

      def enabled?(lvl : LogLevel) : Bool
        lvl.value >= @level.value
      end

      def debug(message : String) : Nil
        log(LogLevel::Debug, message)
      end

      def debug(message : String, fields : Hash(String, FieldValue)?) : Nil
        log(LogLevel::Debug, message, fields)
      end

      def debug(message : String, **fields) : Nil
        log(LogLevel::Debug, message, **fields)
      end

      def info(message : String) : Nil
        log(LogLevel::Info, message)
      end

      def info(message : String, fields : Hash(String, FieldValue)?) : Nil
        log(LogLevel::Info, message, fields)
      end

      def info(message : String, **fields) : Nil
        log(LogLevel::Info, message, **fields)
      end

      def warn(message : String) : Nil
        log(LogLevel::Warn, message)
      end

      def warn(message : String, fields : Hash(String, FieldValue)?) : Nil
        log(LogLevel::Warn, message, fields)
      end

      def warn(message : String, **fields) : Nil
        log(LogLevel::Warn, message, **fields)
      end

      def error(message : String) : Nil
        log(LogLevel::Error, message)
      end

      def error(message : String, fields : Hash(String, FieldValue)?) : Nil
        log(LogLevel::Error, message, fields)
      end

      def error(message : String, **fields) : Nil
        log(LogLevel::Error, message, **fields)
      end

      def log(
        lvl : LogLevel,
        message : String,
        fields : Hash(String, FieldValue)? = nil,
        timestamp : Time = Time.utc,
      ) : Nil
        return unless enabled?(lvl)

        line = case @format
               in LogFormat::Json
                 format_json(lvl, message, timestamp) do |json|
                   if f = fields
                     f.each do |k, v|
                       write_json_field(json, k, v)
                     end
                   end
                 end
               in LogFormat::Text
                 format_text(lvl, message, timestamp) do |io|
                   if f = fields
                     f.each do |k, v|
                       write_text_field(io, k, v)
                     end
                   end
                 end
               end

        emit_line(line)
      end

      def log(
        lvl : LogLevel,
        message : String,
        timestamp : Time = Time.utc,
        **fields,
      ) : Nil
        return unless enabled?(lvl)

        line = case @format
               in LogFormat::Json
                 format_json(lvl, message, timestamp) do |json|
                   fields.each do |k, v|
                     write_json_field(json, k.to_s, v)
                   end
                 end
               in LogFormat::Text
                 format_text(lvl, message, timestamp) do |io|
                   fields.each do |k, v|
                     write_text_field(io, k.to_s, v)
                   end
                 end
               end

        emit_line(line)
      end

      private def emit_line(line : String) : Nil
        @mutex.synchronize do
          @io.puts(line)
          @io.flush
        end
      end

      private def format_json(lvl : LogLevel, message : String, timestamp : Time, &) : String
        JSON.build do |json|
          json.object do
            json.field "ts", timestamp.to_utc.to_rfc3339(fraction_digits: 6)
            json.field "level", lvl.label
            json.field "service", @service
            if nid = @node_id
              json.field "node_id", nid
            end
            if r = @role
              json.field "role", r
            end
            json.field "msg", message
            yield json
          end
        end
      end

      private def format_text(lvl : LogLevel, message : String, timestamp : Time, &) : String
        String.build do |io|
          io << "ts=" << timestamp.to_utc.to_rfc3339(fraction_digits: 6)
          io << " level=" << lvl.label
          io << " service="
          append_text_value(io, @service)
          if nid = @node_id
            io << " node_id="
            append_text_value(io, nid)
          end
          if r = @role
            io << " role="
            append_text_value(io, r)
          end
          io << " msg="
          append_text_value(io, message)
          yield io
        end
      end

      private def write_json_field(json : JSON::Builder, key : String, value) : Nil
        case value
        when Nil
          json.field key, nil
        when String, Int, Float, Bool
          json.field key, value
        else
          json.field key, value.to_s
        end
      end

      private def write_text_field(io : IO, key : String, value) : Nil
        io << ' ' << key << '='
        case value
        when Nil
          io << "null"
        when Bool, Int, Float
          io << value
        when String
          append_text_value(io, value)
        else
          append_text_value(io, value.to_s)
        end
      end

      private def append_text_value(io : IO, str : String) : Nil
        needs_quotes = str.empty? || str.each_char.any? { |c| c.whitespace? || c == '"' || c == '=' || c == '\\' }
        if needs_quotes
          io << str.inspect
        else
          io << str
        end
      end
    end
  end
end
