require "atomic"
require "openssl"
require "socket"
require "sync"

module Querious
  module Security
    # Thread-safe wrapper around `OpenSSL::SSL::Context::Server` supporting
    # zero-downtime certificate and private-key hot-reload from disk (e.g., via
    # Kubernetes Secret projection / cert-manager rotation, background mtime polling,
    # or explicit `SIGHUP` reload).
    #
    # If a reload encounters missing, half-written, corrupt, or mismatched cert/key
    # files, the error is raised cleanly WITHOUT clobbering the currently valid
    # `OpenSSL::SSL::Context::Server`.
    class ReloadableTlsContext
      getter cert_path : String
      getter key_path : String
      getter alpn_protocols : Array(String)?
      getter ca_path : String?
      getter poll_interval : Time::Span
      getter? check_mtime_on_access : Bool

      @mutex = Sync::RWLock.new
      @context : OpenSSL::SSL::Context::Server
      @cert_mtime : Time
      @key_mtime : Time
      @cert_size : Int64
      @key_size : Int64
      @reload_count : Int64 = 0_i64
      @last_reloaded_at : Time
      @on_reload : Proc(OpenSSL::SSL::Context::Server, Nil)?
      @on_error : Proc(Exception, Nil)?

      @watching = Atomic(Bool).new(false)
      @watch_mutex = Sync::Mutex.new
      @stop_ch : Channel(Nil)? = nil
      @done_ch : Channel(Nil)? = nil

      def initialize(
        @cert_path : String,
        @key_path : String,
        @alpn_protocols : Array(String)? = nil,
        @ca_path : String? = nil,
        @poll_interval : Time::Span = 30.seconds,
        @check_mtime_on_access : Bool = false,
        @on_reload : Proc(OpenSSL::SSL::Context::Server, Nil)? = nil,
        @on_error : Proc(Exception, Nil)? = nil,
      )
        cert_info = File.info(@cert_path)
        key_info = File.info(@key_path)
        @context = build_context
        @cert_mtime = cert_info.modification_time
        @key_mtime = key_info.modification_time
        @cert_size = cert_info.size.to_i64
        @key_size = key_info.size.to_i64
        @last_reloaded_at = Time.utc
      end

      def on_reload=(cb : Proc(OpenSSL::SSL::Context::Server, Nil)?) : Nil
        @mutex.write { @on_reload = cb }
      end

      def on_error=(cb : Proc(Exception, Nil)?) : Nil
        @mutex.write { @on_error = cb }
      end

      def cert_mtime : Time
        @mutex.read { @cert_mtime }
      end

      def key_mtime : Time
        @mutex.read { @key_mtime }
      end

      def reload_count : Int64
        @mutex.read { @reload_count }
      end

      def last_reloaded_at : Time
        @mutex.read { @last_reloaded_at }
      end

      def watching? : Bool
        @watching.get
      end

      # Returns the active `OpenSSL::SSL::Context::Server` atomically.
      # When `check_mtime_on_access?` is enabled, checks for updated cert/key files
      # first and swaps cleanly if valid (preserving the existing context on error).
      def current : OpenSSL::SSL::Context::Server
        if @check_mtime_on_access
          begin
            reload_if_changed!
          rescue ex
            err_cb = @mutex.read { @on_error }
            err_cb.try(&.call(ex))
          end
        end
        @mutex.read { @context }
      end

      # Unconditionally builds a fresh `OpenSSL::SSL::Context::Server` from
      # `cert_path` and `key_path` and swaps it in atomically.
      #
      # Raises on invalid/missing/corrupt files WITHOUT modifying the active context.
      def reload! : Bool
        cert_info = File.info(@cert_path)
        key_info = File.info(@key_path)
        new_ctx = build_context

        cb = @mutex.write do
          @context = new_ctx
          @cert_mtime = cert_info.modification_time
          @key_mtime = key_info.modification_time
          @cert_size = cert_info.size.to_i64
          @key_size = key_info.size.to_i64
          @reload_count += 1_i64
          @last_reloaded_at = Time.utc
          @on_reload
        end

        cb.try(&.call(new_ctx))
        true
      end

      # Checks whether `cert_path` or `key_path` has a newer modification time or
      # different file size than the currently loaded certificate/key, and calls
      # `reload!` if changed. Returns `true` if reloaded, `false` if unchanged.
      def reload_if_changed! : Bool
        cert_info = File.info?(@cert_path)
        key_info = File.info?(@key_path)
        return false unless cert_info && key_info

        changed = @mutex.read do
          cert_info.modification_time != @cert_mtime ||
            key_info.modification_time != @key_mtime ||
            cert_info.size.to_i64 != @cert_size ||
            key_info.size.to_i64 != @key_size
        end
        return false unless changed

        reload!
      end

      # Starts an optional background fiber that polls cert/key mtimes every
      # `poll_interval` and invokes `reload_if_changed!`.
      def start_watcher : self
        @watch_mutex.synchronize do
          return self if @watching.get
          @watching.set(true)
          stop_ch = Channel(Nil).new(1)
          done_ch = Channel(Nil).new(1)
          @stop_ch = stop_ch
          @done_ch = done_ch
          interval = @poll_interval

          spawn do
            begin
              loop do
                select
                when stop_ch.receive?
                  break
                when timeout(interval)
                  break unless @watching.get
                  begin
                    reload_if_changed!
                  rescue ex
                    err_cb = @mutex.read { @on_error }
                    err_cb.try(&.call(ex))
                  end
                end
              end
            ensure
              @watching.set(false)
              done_ch.close
            end
          end
        end
        self
      end

      # Stops the background mtime watcher fiber cleanly if running.
      def stop_watcher : Nil
        stop_ch : Channel(Nil)? = nil
        done_ch : Channel(Nil)? = nil
        @watch_mutex.synchronize do
          @watching.set(false)
          stop_ch = @stop_ch
          done_ch = @done_ch
          @stop_ch = nil
          @done_ch = nil
        end
        stop_ch.try { |ch| ch.close unless ch.closed? }
        done_ch.try(&.receive?)
      end

      # Builds a fresh `OpenSSL::SSL::Context::Server` from the same `cert_path`,
      # `key_path`, and `ca_path` using the specified `alpn_protocols` (e.g.
      # `["http/1.1"]` for HTTP/1.1 listeners or `nil` for non-HTTP protocols
      # like PostgreSQL wire) so multi-protocol daemons do not advertise `"h2"`
      # on HTTP/1.1 sockets.
      def build_context_for(alpn_protocols : Array(String)? = @alpn_protocols) : OpenSSL::SSL::Context::Server
        ctx = OpenSSL::SSL::Context::Server.new
        ctx.certificate_chain = @cert_path
        ctx.private_key = @key_path
        if ca = @ca_path
          if File.directory?(ca)
            ctx.ca_certificates_path = ca
          else
            ctx.ca_certificates = ca
          end
        end
        if protos = alpn_protocols
          clean = protos.reject(&.empty?)
          unless clean.empty?
            ctx.alpn_protocol = clean.first
          end
        end
        ctx
      end

      private def build_context : OpenSSL::SSL::Context::Server
        build_context_for(@alpn_protocols)
      end
    end

    # `Socket::Server` wrapper that fetches the active `OpenSSL::SSL::Context::Server`
    # on every accepted connection, enabling zero-downtime TLS certificate hot-reload
    # on stdlib `HTTP::Server` without restarting or rebinding the listening socket.
    class ReloadableTlsServer
      include ::Socket::Server

      getter wrapped : ::Socket::Server
      property? sync_close : Bool
      getter? closed : Bool = false
      property start_immediately : Bool = true

      @context : Atomic(OpenSSL::SSL::Context::Server)
      @context_provider : Proc(OpenSSL::SSL::Context::Server)?

      def initialize(
        @wrapped : ::Socket::Server,
        context : OpenSSL::SSL::Context::Server,
        @sync_close : Bool = true,
        @start_immediately : Bool = true,
        @context_provider : Proc(OpenSSL::SSL::Context::Server)? = nil,
      )
        @context = Atomic(OpenSSL::SSL::Context::Server).new(context)
      end

      def self.new(
        wrapped : ::Socket::Server,
        reloadable : ReloadableTlsContext,
        sync_close : Bool = true,
        start_immediately : Bool = true,
      )
        new(
          wrapped: wrapped,
          context: reloadable.current,
          sync_close: sync_close,
          start_immediately: start_immediately,
          context_provider: -> { reloadable.current },
        )
      end

      def context : OpenSSL::SSL::Context::Server
        if provider = @context_provider
          provider.call
        else
          @context.get(:acquire)
        end
      end

      def context=(ctx : OpenSSL::SSL::Context::Server) : OpenSSL::SSL::Context::Server
        @context.set(ctx, :release)
        ctx
      end

      def accept : OpenSSL::SSL::Socket::Server
        new_ssl_socket(@wrapped.accept)
      end

      def accept? : OpenSSL::SSL::Socket::Server?
        if socket = @wrapped.accept?
          new_ssl_socket(socket)
        end
      end

      def close : Nil
        return if @closed
        @closed = true
        @wrapped.close if @sync_close
      end

      def local_address : ::Socket::Address
        @wrapped.local_address
      end

      private def new_ssl_socket(io)
        OpenSSL::SSL::Socket::Server.new(io, context, sync_close: @sync_close, accept: @start_immediately)
      rescue ex
        io.close rescue nil
        raise ex
      end
    end
  end
end
