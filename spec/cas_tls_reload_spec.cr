require "./spec_helper"
require "file_utils"
require "socket"

private module TlsSpecHelper
  def self.generate_self_signed_cert(dir : String, name : String, cn : String) : {String, String}
    cert_path = File.join(dir, "#{name}.crt")
    key_path = File.join(dir, "#{name}.key")
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(
      "openssl",
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key_path,
        "-out", cert_path,
        "-days", "1",
        "-subj", "/CN=#{cn}",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
      ],
      output: stdout,
      error: stderr,
    )
    raise "openssl req failed: #{stderr}" unless status.success?
    {cert_path, key_path}
  end

  # Performs a real TLS handshake against `127.0.0.1:port` verifying the server's
  # certificate strictly against `trusted_cert_path`. Returns `true` if verified,
  # `false` if certificate verification fails.
  def self.verify_server_cert?(port : Int32, trusted_cert_path : String) : Bool
    ctx = OpenSSL::SSL::Context::Client.new
    ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER
    ctx.ca_certificates = trusted_cert_path

    tcp = TCPSocket.new("127.0.0.1", port)
    begin
      ssl = OpenSSL::SSL::Socket::Client.new(tcp, context: ctx, sync_close: true, hostname: "127.0.0.1")
      ssl.close rescue nil
      true
    rescue OpenSSL::SSL::Error
      false
    ensure
      tcp.close rescue nil
    end
  end
end

private class LegacyUnversionedBackend < QueryFlow::Security::ControlPlaneBackend
  @data : Bytes? = nil

  def read_state : Bytes?
    @data.try(&.dup)
  end

  def write_state(data : Bytes) : Nil
    @data = data.dup
  end
end

private class AlwaysConflictingCasBackend < QueryFlow::Security::ControlPlaneBackend
  @inner = QueryFlow::Security::MemoryControlPlaneBackend.new

  def read_state : Bytes?
    @inner.read_state
  end

  def write_state(data : Bytes) : Nil
    @inner.write_state(data)
  end

  def read_state_versioned : {Int64, Bytes}?
    @inner.read_state_versioned
  end

  def write_state_cas(expected_version : Int64, new_version : Int64, data : Bytes) : Bool
    false
  end
end

describe "ControlPlaneStore Optimistic CAS & ReloadableTlsContext" do
  describe "ControlPlaneStore optimistic CAS concurrency" do
    it "merges concurrent mutations across two stores sharing a MemoryControlPlaneBackend with zero lost updates" do
      backend = QueryFlow::Security::MemoryControlPlaneBackend.new
      auth_a = QueryFlow::Security::AuthProvider.new
      auth_b = QueryFlow::Security::AuthProvider.new
      store_a = QueryFlow::Security::ControlPlaneStore.new(backend: backend, auth_provider: auth_a)
      store_b = QueryFlow::Security::ControlPlaneStore.new(backend: backend, auth_provider: auth_b)

      store_a.create_tenant("acme", display_name: "Acme")
      store_a.version.should eq(1_i64)
      store_b.reload!
      store_b.version.should eq(1_i64)

      # Store A commits v2 while Store B still holds stale v1
      key_a, secret_a = store_a.create_api_key("acme", "key-from-a", [QueryFlow::Security::Role::Query])
      store_a.version.should eq(2_i64)
      store_b.version.should eq(1_i64)

      # Store B creates key-from-b from stale v1 -> CAS conflict -> reloads v2 -> merges -> commits v3
      key_b, secret_b = store_b.create_api_key("acme", "key-from-b", [QueryFlow::Security::Role::Ingest])
      store_b.version.should eq(3_i64)

      # Both keys must exist in Store B immediately, and in Store A after reload!
      store_b.list_api_keys("acme").map(&.key_id).sort.should eq([key_a.key_id, key_b.key_id].sort)
      store_a.reload!
      store_a.version.should eq(3_i64)
      store_a.list_api_keys("acme").map(&.key_id).sort.should eq([key_a.key_id, key_b.key_id].sort)

      # Both AuthProviders authenticate both secrets
      auth_a.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{secret_a}"}, QueryFlow::Security::Role::Query).tenant_id.should eq("acme")
      auth_a.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{secret_b}"}, QueryFlow::Security::Role::Ingest).tenant_id.should eq("acme")
      auth_b.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{secret_a}"}, QueryFlow::Security::Role::Query).tenant_id.should eq("acme")
      auth_b.authenticate_http(HTTP::Headers{"Authorization" => "Bearer #{secret_b}"}, QueryFlow::Security::Role::Ingest).tenant_id.should eq("acme")
    end

    it "handles concurrent parallel fibers across two stores on FileControlPlaneBackend with zero lost updates" do
      tmp_dir = File.join(Dir.tempdir, "queryflow-cp-cas-spec-#{Random::Secure.hex(6)}")
      FileUtils.mkdir_p(tmp_dir)
      begin
        state_path = File.join(tmp_dir, "control_plane.json")
        backend_a = QueryFlow::Security::FileControlPlaneBackend.new(state_path)
        backend_b = QueryFlow::Security::FileControlPlaneBackend.new(state_path)

        store_a = QueryFlow::Security::ControlPlaneStore.new(backend: backend_a, max_cas_retries: 20)
        store_b = QueryFlow::Security::ControlPlaneStore.new(backend: backend_b, max_cas_retries: 20)

        store_a.create_tenant("beta")
        store_b.reload!

        done = Channel(String).new(8)
        4.times do |i|
          spawn do
            k, _ = store_a.create_api_key("beta", "a-key-#{i}", [QueryFlow::Security::Role::Query])
            done.send(k.key_id)
          end
          spawn do
            k, _ = store_b.create_api_key("beta", "b-key-#{i}", [QueryFlow::Security::Role::Ingest])
            done.send(k.key_id)
          end
        end

        created_ids = Array.new(8) { done.receive }.sort
        store_a.reload!
        store_b.reload!

        store_a.list_api_keys("beta").map(&.key_id).sort.should eq(created_ids)
        store_b.list_api_keys("beta").map(&.key_id).sort.should eq(created_ids)
        store_a.version.should eq(9_i64) # 1 tenant + 8 keys
      ensure
        FileUtils.rm_rf(tmp_dir)
      end
    end

    it "raises CasConflictError when max_cas_retries is exhausted and stays backward-compatible with legacy backends" do
      conflict_store = QueryFlow::Security::ControlPlaneStore.new(
        backend: AlwaysConflictingCasBackend.new,
        max_cas_retries: 2,
      )
      expect_raises(QueryFlow::Security::CasConflictError, /CAS conflict/) do
        conflict_store.create_tenant("doomed")
      end

      legacy_backend = LegacyUnversionedBackend.new
      legacy_store = QueryFlow::Security::ControlPlaneStore.new(backend: legacy_backend)
      legacy_store.create_tenant("legacy")
      key, _ = legacy_store.create_api_key("legacy", "k1", [QueryFlow::Security::Role::Query])

      legacy_store2 = QueryFlow::Security::ControlPlaneStore.new(backend: legacy_backend)
      legacy_store2.get_tenant("legacy").should_not be_nil
      legacy_store2.get_api_key(key.key_id).should_not be_nil
    end
  end

  describe QueryFlow::Security::ReloadableTlsContext do
    it "loads a real cert+key, hot-reloads on disk rotation, preserves previous context on corrupt files, and supports watcher" do
      tmp_dir = File.join(Dir.tempdir, "queryflow-tls-spec-#{Random::Secure.hex(6)}")
      FileUtils.mkdir_p(tmp_dir)
      begin
        cert1, key1 = TlsSpecHelper.generate_self_signed_cert(tmp_dir, "v1", "v1.queryflow.test")
        cert2, key2 = TlsSpecHelper.generate_self_signed_cert(tmp_dir, "v2", "v2.queryflow.test")
        cert3, key3 = TlsSpecHelper.generate_self_signed_cert(tmp_dir, "v3", "v3.queryflow.test")

        live_cert = File.join(tmp_dir, "live.crt")
        live_key = File.join(tmp_dir, "live.key")
        FileUtils.cp(cert1, live_cert)
        FileUtils.cp(key1, live_key)

        callback_count = Atomic(Int32).new(0)
        rtls = QueryFlow::Security::ReloadableTlsContext.new(
          cert_path: live_cert,
          key_path: live_key,
          alpn_protocols: ["h2"],
          poll_interval: 25.milliseconds,
          on_reload: ->(_ctx : OpenSSL::SSL::Context::Server) { callback_count.add(1); nil },
        )

        rtls.reload_count.should eq(0_i64)
        rtls.reload_if_changed!.should be_false

        # Bind a live ReloadableTlsServer on an ephemeral port
        tcp_server = TCPServer.new("127.0.0.1", 0)
        port = tcp_server.local_address.port
        tls_server = QueryFlow::Security::ReloadableTlsServer.new(tcp_server, rtls)
        running = Atomic(Bool).new(true)
        accept_done = Channel(Nil).new(1)
        spawn do
          begin
            while running.get
              begin
                sock = tls_server.accept?
                break unless sock
                sock.close rescue nil
              rescue OpenSSL::SSL::Error
                # Expected when a test client rejects an untrusted certificate
              rescue IO::Error | Socket::Error
                break unless running.get
              end
            end
          ensure
            accept_done.close
          end
        end

        begin
          # 1. Serves cert1 initially
          TlsSpecHelper.verify_server_cert?(port, cert1).should be_true
          TlsSpecHelper.verify_server_cert?(port, cert2).should be_false

          # 2. Rotate cert+key on disk to v2 and bump mtime explicitly
          FileUtils.cp(cert2, live_cert)
          FileUtils.cp(key2, live_key)
          future_t = Time.utc + 2.seconds
          File.utime(future_t, future_t, live_cert)
          File.utime(future_t, future_t, live_key)

          rtls.reload_if_changed!.should be_true
          rtls.reload_count.should eq(1_i64)
          callback_count.get.should eq(1)

          # Same listener now serves cert2 without restart!
          TlsSpecHelper.verify_server_cert?(port, cert2).should be_true
          TlsSpecHelper.verify_server_cert?(port, cert1).should be_false

          # 3. Corrupt cert replacement raises cleanly WITHOUT clobbering working cert2 context
          File.write(live_cert, "-----BEGIN CERTIFICATE-----\nCORRUPT_HALF_WRITTEN_DATA\n")
          future_t2 = Time.utc + 4.seconds
          File.utime(future_t2, future_t2, live_cert)

          expect_raises(OpenSSL::Error) do
            rtls.reload!
          end
          rtls.reload_count.should eq(1_i64)
          TlsSpecHelper.verify_server_cert?(port, cert2).should be_true

          # 4. Background watcher auto-reloads when valid cert3 is written
          rtls.start_watcher
          rtls.watching?.should be_true
          begin
            FileUtils.cp(cert3, live_cert)
            FileUtils.cp(key3, live_key)
            future_t3 = Time.utc + 6.seconds
            File.utime(future_t3, future_t3, live_cert)
            File.utime(future_t3, future_t3, live_key)

            deadline = Time.instant + 2.seconds
            while rtls.reload_count < 2_i64 && Time.instant < deadline
              sleep(15.milliseconds)
            end
            rtls.reload_count.should eq(2_i64)
            TlsSpecHelper.verify_server_cert?(port, cert3).should be_true
            TlsSpecHelper.verify_server_cert?(port, cert2).should be_false
          ensure
            rtls.stop_watcher
            rtls.watching?.should be_false
          end
        ensure
          running.set(false)
          tls_server.close rescue nil
          accept_done.receive?
        end
      ensure
        FileUtils.rm_rf(tmp_dir)
      end
    end

    it "builds per-protocol ALPN TLS contexts via build_context_for without advertising h2 on HTTP/1.1" do
      tmp_dir = File.tempname("queryflow-tls-alpn")
      Dir.mkdir_p(tmp_dir)
      begin
        cert1, key1 = TlsSpecHelper.generate_self_signed_cert(tmp_dir, "alpn", "alpn.local")
        rtls = QueryFlow::Security::ReloadableTlsContext.new(
          cert_path: cert1,
          key_path: key1,
          alpn_protocols: ["h2"],
        )

        http1_ctx = rtls.build_context_for(["http/1.1"])
        tcp = TCPServer.new("127.0.0.1", 0)
        port = tcp.local_address.port
        tls_server = QueryFlow::Security::ReloadableTlsServer.new(tcp, http1_ctx)
        done = Channel(Nil).new(1)
        spawn do
          begin
            if s = tls_server.accept?
              s.close rescue nil
            end
          rescue
          ensure
            done.close
          end
        end

        begin
          cctx = OpenSSL::SSL::Context::Client.new
          cctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          cctx.ca_certificates = cert1
          cctx.alpn_protocol = "http/1.1"
          sock = TCPSocket.new("127.0.0.1", port)
          begin
            ssl = OpenSSL::SSL::Socket::Client.new(sock, context: cctx, sync_close: true, hostname: "127.0.0.1")
            ssl.alpn_protocol.should eq("http/1.1")
            ssl.close rescue nil
          ensure
            sock.close rescue nil
          end
        ensure
          tls_server.close rescue nil
          done.receive?
        end
      ensure
        FileUtils.rm_rf(tmp_dir)
      end
    end
  end
end
