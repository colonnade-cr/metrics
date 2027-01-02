require "base64"
require "http/client"
require "json"
require "openssl/lib_crypto"
require "sync"
require "uri"
require "queryflow-engine"

module QueryFlow
  # OIDC/JWKS asymmetric JWT (`RS256` / `ES256`) verification, ASN.1 DER encoding, and signing.
  module Security
    # :nodoc:
    module LibCryptoJwks
      # :nodoc:
      alias EVP_PKEY = Void*
      # :nodoc:
      alias EVP_PKEY_CTX = Void*
      # :nodoc:
      alias EVP_MD = LibCrypto::EVP_MD
      # :nodoc:
      alias EVP_MD_CTX = LibCrypto::EVP_MD_CTX
      # :nodoc:
      alias BIO = LibCrypto::Bio*

      # :nodoc:
      {% if flag?(:win32) %}
        @[Link("kernel32")]
        lib LibWinDl
          fun get_module_handle_a = GetModuleHandleA(module_name : UInt8*) : Void*
          fun get_proc_address = GetProcAddress(module_handle : Void*, proc_name : UInt8*) : Void*
        end
      {% else %}
        {% if flag?(:linux) %}
          @[Link("dl")]
        {% end %}
        lib LibDl
          {% if flag?(:darwin) %}
            # Default dynamic-linker handle on macOS (`RTLD_DEFAULT`).
            RTLD_DEFAULT = Pointer(Void).new(0xfffffffffffffffe_u64)
          {% else %}
            # Default dynamic-linker handle on POSIX systems (`RTLD_DEFAULT`).
            RTLD_DEFAULT = Pointer(Void).null
          {% end %}
          fun dlsym(handle : Void*, symbol : LibC::Char*) : Void*
        end
      {% end %}

      # :nodoc:
      private def self.resolve(name : String) : Void*
        ptr = Pointer(Void).null
        {% if flag?(:win32) %}
          {"libcrypto-3-x64.dll", "libcrypto-3.dll", "libcrypto-1_1-x64.dll", nil}.each do |dll|
            mod = dll ? LibWinDl.get_module_handle_a(dll.to_unsafe) : LibWinDl.get_module_handle_a(Pointer(UInt8).null)
            next if mod.null?
            cand = LibWinDl.get_proc_address(mod, name.to_unsafe)
            unless cand.null?
              ptr = cand
              break
            end
          end
        {% else %}
          ptr = LibDl.dlsym(LibDl::RTLD_DEFAULT, name)
        {% end %}
        raise RuntimeError.new("OpenSSL symbol #{name} not found in linked libcrypto") if ptr.null?
        ptr
      end

      @@fn_bio_new_mem_buf : Proc(Void*, LibC::Int, BIO)?
      @@fn_bio_free : Proc(BIO, LibC::Int)?
      @@fn_d2i_pubkey : Proc(EVP_PKEY*, UInt8**, LibC::Long, EVP_PKEY)?
      @@fn_i2d_pubkey : Proc(EVP_PKEY, UInt8**, LibC::Int)?
      @@fn_pem_read_bio_pubkey : Proc(BIO, EVP_PKEY*, Void*, Void*, EVP_PKEY)?
      @@fn_pem_read_bio_private_key : Proc(BIO, EVP_PKEY*, Void*, Void*, EVP_PKEY)?
      @@fn_evp_pkey_free : Proc(EVP_PKEY, Void)?
      @@fn_evp_digest_verify_init : Proc(EVP_MD_CTX, EVP_PKEY_CTX*, EVP_MD, Void*, EVP_PKEY, LibC::Int)?
      @@fn_evp_digest_verify_update : Proc(EVP_MD_CTX, Void*, LibC::SizeT, LibC::Int)?
      @@fn_evp_digest_verify_final : Proc(EVP_MD_CTX, UInt8*, LibC::SizeT, LibC::Int)?
      @@fn_evp_digest_sign_init : Proc(EVP_MD_CTX, EVP_PKEY_CTX*, EVP_MD, Void*, EVP_PKEY, LibC::Int)?
      @@fn_evp_digest_sign_update : Proc(EVP_MD_CTX, Void*, LibC::SizeT, LibC::Int)?
      @@fn_evp_digest_sign_final : Proc(EVP_MD_CTX, UInt8*, LibC::SizeT*, LibC::Int)?

      # :nodoc:
      def self.bio_new_mem_buf(buf : Void*, len : LibC::Int) : BIO
        fn = @@fn_bio_new_mem_buf ||= Proc(Void*, LibC::Int, BIO).new(resolve("BIO_new_mem_buf"), Pointer(Void).null)
        fn.call(buf, len)
      end

      # :nodoc:
      def self.bio_free(a : BIO) : LibC::Int
        fn = @@fn_bio_free ||= Proc(BIO, LibC::Int).new(resolve("BIO_free"), Pointer(Void).null)
        fn.call(a)
      end

      # :nodoc:
      def self.d2i_pubkey(a : EVP_PKEY*?, pp : UInt8**, length : LibC::Long) : EVP_PKEY
        fn = @@fn_d2i_pubkey ||= Proc(EVP_PKEY*, UInt8**, LibC::Long, EVP_PKEY).new(resolve("d2i_PUBKEY"), Pointer(Void).null)
        fn.call(a || Pointer(EVP_PKEY).null, pp, length)
      end

      # :nodoc:
      def self.i2d_pubkey(a : EVP_PKEY, pp : UInt8**?) : LibC::Int
        fn = @@fn_i2d_pubkey ||= Proc(EVP_PKEY, UInt8**, LibC::Int).new(resolve("i2d_PUBKEY"), Pointer(Void).null)
        fn.call(a, pp || Pointer(Pointer(UInt8)).null)
      end

      # :nodoc:
      def self.pem_read_bio_pubkey(bp : BIO, x : EVP_PKEY*?, cb : Void*?, u : Void*?) : EVP_PKEY
        fn = @@fn_pem_read_bio_pubkey ||= Proc(BIO, EVP_PKEY*, Void*, Void*, EVP_PKEY).new(resolve("PEM_read_bio_PUBKEY"), Pointer(Void).null)
        fn.call(bp, x || Pointer(EVP_PKEY).null, cb || Pointer(Void).null, u || Pointer(Void).null)
      end

      # :nodoc:
      def self.pem_read_bio_private_key(bp : BIO, x : EVP_PKEY*?, cb : Void*?, u : Void*?) : EVP_PKEY
        fn = @@fn_pem_read_bio_private_key ||= Proc(BIO, EVP_PKEY*, Void*, Void*, EVP_PKEY).new(resolve("PEM_read_bio_PrivateKey"), Pointer(Void).null)
        fn.call(bp, x || Pointer(EVP_PKEY).null, cb || Pointer(Void).null, u || Pointer(Void).null)
      end

      # :nodoc:
      def self.evp_pkey_free(pkey : EVP_PKEY) : Void
        fn = @@fn_evp_pkey_free ||= Proc(EVP_PKEY, Void).new(resolve("EVP_PKEY_free"), Pointer(Void).null)
        fn.call(pkey)
      end

      # :nodoc:
      def self.evp_md_ctx_new : EVP_MD_CTX
        LibCrypto.evp_md_ctx_new
      end

      # :nodoc:
      def self.evp_md_ctx_free(ctx : EVP_MD_CTX) : Void
        LibCrypto.evp_md_ctx_free(ctx)
      end

      # :nodoc:
      def self.evp_sha256 : EVP_MD
        LibCrypto.evp_sha256
      end

      # :nodoc:
      def self.evp_digest_verify_init(
        ctx : EVP_MD_CTX,
        pctx : EVP_PKEY_CTX*?,
        type : EVP_MD,
        e : Void*?,
        pkey : EVP_PKEY,
      ) : LibC::Int
        fn = @@fn_evp_digest_verify_init ||= Proc(EVP_MD_CTX, EVP_PKEY_CTX*, EVP_MD, Void*, EVP_PKEY, LibC::Int).new(resolve("EVP_DigestVerifyInit"), Pointer(Void).null)
        fn.call(ctx, pctx || Pointer(EVP_PKEY_CTX).null, type, e || Pointer(Void).null, pkey)
      end

      # :nodoc:
      def self.evp_digest_verify_update(ctx : EVP_MD_CTX, d : Void*, cnt : LibC::SizeT) : LibC::Int
        fn = @@fn_evp_digest_verify_update ||= Proc(EVP_MD_CTX, Void*, LibC::SizeT, LibC::Int).new(resolve("EVP_DigestVerifyUpdate"), Pointer(Void).null)
        fn.call(ctx, d, cnt)
      end

      # :nodoc:
      def self.evp_digest_verify_final(ctx : EVP_MD_CTX, sig : UInt8*, siglen : LibC::SizeT) : LibC::Int
        fn = @@fn_evp_digest_verify_final ||= Proc(EVP_MD_CTX, UInt8*, LibC::SizeT, LibC::Int).new(resolve("EVP_DigestVerifyFinal"), Pointer(Void).null)
        fn.call(ctx, sig, siglen)
      end

      # :nodoc:
      def self.evp_digest_sign_init(
        ctx : EVP_MD_CTX,
        pctx : EVP_PKEY_CTX*?,
        type : EVP_MD,
        e : Void*?,
        pkey : EVP_PKEY,
      ) : LibC::Int
        fn = @@fn_evp_digest_sign_init ||= Proc(EVP_MD_CTX, EVP_PKEY_CTX*, EVP_MD, Void*, EVP_PKEY, LibC::Int).new(resolve("EVP_DigestSignInit"), Pointer(Void).null)
        fn.call(ctx, pctx || Pointer(EVP_PKEY_CTX).null, type, e || Pointer(Void).null, pkey)
      end

      # :nodoc:
      def self.evp_digest_sign_update(ctx : EVP_MD_CTX, d : Void*, cnt : LibC::SizeT) : LibC::Int
        fn = @@fn_evp_digest_sign_update ||= Proc(EVP_MD_CTX, Void*, LibC::SizeT, LibC::Int).new(resolve("EVP_DigestSignUpdate"), Pointer(Void).null)
        fn.call(ctx, d, cnt)
      end

      # :nodoc:
      def self.evp_digest_sign_final(ctx : EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT*) : LibC::Int
        fn = @@fn_evp_digest_sign_final ||= Proc(EVP_MD_CTX, UInt8*, LibC::SizeT*, LibC::Int).new(resolve("EVP_DigestSignFinal"), Pointer(Void).null)
        fn.call(ctx, sigret, siglen)
      end
    end

    # Pure-Crystal ASN.1 DER encoders and ECDSA P1363 <-> DER signature converters
    # used to translate RFC 7517 JWKs into OpenSSL SubjectPublicKeyInfo (SPKI) DER
    # without touching deprecated low-level RSA/EC_KEY structs.
    module Asn1Der
      # ASN.1 UNIVERSAL INTEGER tag byte (`0x02`).
      TAG_INTEGER = 0x02_u8
      # ASN.1 UNIVERSAL BIT STRING tag byte (`0x03`).
      TAG_BIT_STRING = 0x03_u8
      # ASN.1 UNIVERSAL SEQUENCE tag byte (`0x30`).
      TAG_SEQUENCE = 0x30_u8

      # AlgorithmIdentifier for rsaEncryption (1.2.840.113549.1.1.1) + NULL
      RSA_ALGO_ID = Bytes[
        0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00,
      ]

      # AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
      EC_P256_ALGO_ID = Bytes[
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
      ]

      # Writes a DER definite-form length encoding of `len` to `io`.
      def self.encode_length(io : IO, len : Int32) : Nil
        if len < 0x80
          io.write_byte(len.to_u8)
        else
          # Count minimal big-endian bytes needed
          tmp = len
          buf = StaticArray(UInt8, 4).new(0_u8)
          count = 0
          while tmp > 0
            buf[count] = (tmp & 0xff).to_u8
            tmp >>= 8
            count += 1
          end
          io.write_byte((0x80 | count).to_u8)
          (count - 1).downto(0) do |i|
            io.write_byte(buf[i])
          end
        end
      end

      # Encodes a single DER Tag-Length-Value element for `tag` and `content`.
      def self.encode_tlv(tag : UInt8, content : Bytes) : Bytes
        io = IO::Memory.new(content.size + 6)
        io.write_byte(tag)
        encode_length(io, content.size)
        io.write(content)
        io.to_slice
      end

      # Encodes an unsigned big-endian integer as a DER INTEGER, stripping extra
      # leading zeros and prepending `0x00` if the MSB is set so the value stays positive.
      def self.encode_unsigned_integer(raw : Bytes) : Bytes
        start = 0
        while start < raw.size - 1 && raw[start] == 0x00_u8
          start += 1
        end
        trimmed = raw[start, raw.size - start]
        if trimmed.empty?
          return encode_tlv(TAG_INTEGER, Bytes[0x00])
        end

        if (trimmed[0] & 0x80_u8) != 0_u8
          padded = Bytes.new(trimmed.size + 1)
          padded[0] = 0x00_u8
          trimmed.copy_to(padded + 1)
          encode_tlv(TAG_INTEGER, padded)
        else
          encode_tlv(TAG_INTEGER, trimmed)
        end
      end

      # Encodes `content` as a DER BIT STRING with zero unused trailing bits.
      def self.encode_bit_string(content : Bytes) : Bytes
        buf = Bytes.new(content.size + 1)
        buf[0] = 0x00_u8 # 0 unused bits
        content.copy_to(buf + 1)
        encode_tlv(TAG_BIT_STRING, buf)
      end

      # Concatenates DER-encoded `parts` inside an ASN.1 DER SEQUENCE.
      def self.encode_sequence(*parts : Bytes) : Bytes
        total = parts.sum(&.size)
        io = IO::Memory.new(total)
        parts.each { |p| io.write(p) }
        encode_tlv(TAG_SEQUENCE, io.to_slice)
      end

      # Builds a DER SubjectPublicKeyInfo for an RSA public key from unsigned
      # big-endian modulus `n` and public exponent `e`.
      def self.rsa_spki_der(n : Bytes, e : Bytes) : Bytes
        raise ArgumentError.new("RSA modulus n cannot be empty") if n.empty?
        raise ArgumentError.new("RSA exponent e cannot be empty") if e.empty?

        rsa_pub_key = encode_sequence(encode_unsigned_integer(n), encode_unsigned_integer(e))
        encode_sequence(RSA_ALGO_ID, encode_bit_string(rsa_pub_key))
      end

      # Builds a DER SubjectPublicKeyInfo for an EC P-256 public key from `x` and `y`
      # coordinates (left-padded to 32 bytes each).
      def self.ec_p256_spki_der(x : Bytes, y : Bytes) : Bytes
        x32 = fixed_width_coord(x, 32, "x")
        y32 = fixed_width_coord(y, 32, "y")

        point = Bytes.new(65)
        point[0] = 0x04_u8 # uncompressed point indicator
        x32.copy_to(point + 1)
        y32.copy_to(point + 33)

        encode_sequence(EC_P256_ALGO_ID, encode_bit_string(point))
      end

      # Converts an IEEE P1363 raw ECDSA signature (`r || s`, 64 bytes for ES256)
      # into ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` for OpenSSL EVP verification.
      def self.p1363_to_der(raw_sig : Bytes, coord_size : Int32 = 32) : Bytes?
        return nil unless raw_sig.size == coord_size * 2
        r = raw_sig[0, coord_size]
        s = raw_sig[coord_size, coord_size]
        encode_sequence(encode_unsigned_integer(r), encode_unsigned_integer(s))
      end

      # Converts an OpenSSL ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
      # into IEEE P1363 fixed-width `r || s` (64 bytes for ES256) as required by RFC 7515.
      def self.der_to_p1363(der_sig : Bytes, coord_size : Int32 = 32) : Bytes
        pos = 0
        seq_tag, seq_content, pos = read_tlv(der_sig, pos)
        raise ArgumentError.new("Invalid DER ECDSA signature: expected SEQUENCE") unless seq_tag == TAG_SEQUENCE
        raise ArgumentError.new("Invalid DER ECDSA signature: trailing bytes") unless pos == der_sig.size

        inner_pos = 0
        r_tag, r_bytes, inner_pos = read_tlv(seq_content, inner_pos)
        raise ArgumentError.new("Invalid DER ECDSA signature: expected INTEGER r") unless r_tag == TAG_INTEGER

        s_tag, s_bytes, inner_pos = read_tlv(seq_content, inner_pos)
        raise ArgumentError.new("Invalid DER ECDSA signature: expected INTEGER s") unless s_tag == TAG_INTEGER
        raise ArgumentError.new("Invalid DER ECDSA signature: extra data in SEQUENCE") unless inner_pos == seq_content.size

        r_fixed = fixed_width_coord(r_bytes, coord_size, "r")
        s_fixed = fixed_width_coord(s_bytes, coord_size, "s")

        result = Bytes.new(coord_size * 2)
        r_fixed.copy_to(result)
        s_fixed.copy_to(result + coord_size)
        result
      end

      # Normalizes an unsigned big-endian EC coordinate or signature component to exact `width` bytes.
      private def self.fixed_width_coord(raw : Bytes, width : Int32, name : String) : Bytes
        start = 0
        while start < raw.size && raw[start] == 0x00_u8
          start += 1
        end
        trimmed = raw[start, raw.size - start]
        if trimmed.size > width
          raise ArgumentError.new("EC #{name} coordinate exceeds #{width} bytes (#{trimmed.size})")
        end
        result = Bytes.new(width, 0_u8)
        offset = width - trimmed.size
        trimmed.copy_to(result + offset) unless trimmed.empty?
        result
      end

      # Decodes a single DER Tag-Length-Value element starting at `pos`, returning `{tag, content, next_pos}`.
      private def self.read_tlv(data : Bytes, pos : Int32) : {UInt8, Bytes, Int32}
        raise ArgumentError.new("Truncated DER TLV") if pos + 2 > data.size
        tag = data[pos]
        pos += 1

        first_len = data[pos].to_i32
        pos += 1

        length = if (first_len & 0x80) == 0
                   first_len
                 else
                   num_bytes = first_len & 0x7f
                   raise ArgumentError.new("Invalid DER indefinite or oversized length") if num_bytes == 0 || num_bytes > 4
                   raise ArgumentError.new("Truncated DER length") if pos + num_bytes > data.size
                   val = 0
                   num_bytes.times do
                     val = (val << 8) | data[pos].to_i32
                     pos += 1
                   end
                   val
                 end

        raise ArgumentError.new("Truncated DER value") if pos + length > data.size
        content = data[pos, length]
        {tag, content, pos + length}
      end
    end

    # Represents a single public verification key (`RS256` or `ES256`) stored in
    # canonical SubjectPublicKeyInfo DER format and verified via OpenSSL EVP.
    struct JwksKey
      # Optional JWK Key ID (`kid`) used for key selection and rotation.
      getter kid : String?
      # JWT signature algorithm (`"RS256"` or `"ES256"`).
      getter alg : String
      # JWK key type (`"RSA"` or `"EC"`).
      getter kty : String
      # Canonical ASN.1 SubjectPublicKeyInfo DER bytes.
      getter spki_der : Bytes

      # Creates a `JwksKey` for `alg` (`"RS256"` or `"ES256"`) and `spki_der`.
      # Raises `ArgumentError` on unsupported algorithms or empty DER bytes.
      def initialize(
        @alg : String,
        @kty : String,
        @spki_der : Bytes,
        @kid : String? = nil,
      )
        unless @alg == "RS256" || @alg == "ES256"
          raise ArgumentError.new("Unsupported JWKS algorithm: #{@alg.inspect}")
        end
        raise ArgumentError.new("SPKI DER cannot be empty") if @spki_der.empty?
      end

      # Verifies a compact JWT `signing_input` against raw JWT `sig_bytes`
      # (PKCS#1 v1.5 for RS256, IEEE P1363 64-byte `r||s` for ES256).
      def verify(signing_input : String, sig_bytes : Bytes) : Bool
        return false if sig_bytes.empty?

        der_sig = case @alg
                  when "RS256"
                    sig_bytes
                  when "ES256"
                    Asn1Der.p1363_to_der(sig_bytes, 32) || return false
                  else
                    return false
                  end

        ptr = @spki_der.to_unsafe
        pkey = LibCryptoJwks.d2i_pubkey(nil, pointerof(ptr), LibC::Long.new(@spki_der.size))
        return false if pkey.null?

        ctx = LibCryptoJwks.evp_md_ctx_new
        return false if ctx.null?

        begin
          md = LibCryptoJwks.evp_sha256
          return false if LibCryptoJwks.evp_digest_verify_init(ctx, nil, md, nil, pkey) != 1
          input_slice = signing_input.to_slice
          return false if LibCryptoJwks.evp_digest_verify_update(ctx, input_slice.to_unsafe.as(Void*), input_slice.size.to_u64) != 1
          LibCryptoJwks.evp_digest_verify_final(ctx, der_sig.to_unsafe, der_sig.size.to_u64) == 1
        ensure
          LibCryptoJwks.evp_md_ctx_free(ctx)
          LibCryptoJwks.evp_pkey_free(pkey)
        end
      end

      # Builds a `JwksKey` from a PEM-encoded public key (`-----BEGIN PUBLIC KEY-----`).
      def self.from_pem(pem : String, alg : String, kid : String? = nil) : JwksKey
        kty = case alg
              when "RS256" then "RSA"
              when "ES256" then "EC"
              else              raise ArgumentError.new("Unsupported JWKS algorithm: #{alg.inspect}")
              end

        pem_slice = pem.to_slice
        bio = LibCryptoJwks.bio_new_mem_buf(pem_slice.to_unsafe.as(Void*), pem_slice.size.to_i32)
        raise ArgumentError.new("Failed to allocate OpenSSL BIO for PEM public key") if bio.null?

        pkey = Pointer(Void).null
        begin
          pkey = LibCryptoJwks.pem_read_bio_pubkey(bio, nil, nil, nil)
          raise ArgumentError.new("Failed to parse PEM public key") if pkey.null?

          der_len = LibCryptoJwks.i2d_pubkey(pkey, nil)
          raise ArgumentError.new("Failed to encode PEM public key to SPKI DER") if der_len <= 0

          der_buf = Bytes.new(der_len)
          out_ptr = der_buf.to_unsafe
          written = LibCryptoJwks.i2d_pubkey(pkey, pointerof(out_ptr))
          raise ArgumentError.new("Failed to serialize SPKI DER") if written != der_len

          JwksKey.new(alg: alg, kty: kty, spki_der: der_buf, kid: kid)
        ensure
          LibCryptoJwks.evp_pkey_free(pkey) unless pkey.null?
          LibCryptoJwks.bio_free(bio)
        end
      end
    end

    # Thread-safe OIDC / JWKS public-key provider supporting static PEM keys,
    # static JWKS JSON payloads, and auto-refreshing HTTP/HTTPS JWKS endpoints
    # with rate-limited unknown-`kid` refresh for seamless key rotation.
    #
    # ```
    # jwks = QueryFlow::Security::JwksProvider.new(
    #   jwks_url: "https://issuer.example.com/.well-known/jwks.json",
    #   refresh_interval: 5.minutes,
    # )
    # auth = QueryFlow::Security::AuthProvider.new
    # auth.configure_jwt(issuer: "https://issuer.example.com", jwks_provider: jwks)
    # ```
    class JwksProvider
      # Optional HTTP/HTTPS JWKS endpoint URL for automatic key refresh.
      getter jwks_url : String?
      # TTL after which cached remote JWKS keys are refreshed from `#jwks_url`.
      getter refresh_interval : Time::Span
      # Minimum cooldown between forced refreshes triggered by an unknown `kid`.
      getter min_unknown_kid_refresh_interval : Time::Span

      @mutex = Sync::RWLock.new
      @static_keys = [] of JwksKey
      @remote_keys = [] of JwksKey
      @last_refresh : Time? = nil
      @last_unknown_kid_refresh : Time? = nil
      @fetcher : Proc(String, String)?
      @http_timeout : Time::Span

      # Creates a `JwksProvider` with optional remote `jwks_url`, refresh intervals,
      # and custom HTTP `fetcher` callback (useful for testing or custom TLS clients).
      def initialize(
        @jwks_url : String? = nil,
        @refresh_interval : Time::Span = 5.minutes,
        @min_unknown_kid_refresh_interval : Time::Span = 30.seconds,
        @fetcher : Proc(String, String)? = nil,
        @http_timeout : Time::Span = 10.seconds,
      )
      end

      # Adds a static `JwksKey` (replacing any existing static key with the same `kid` and `alg`).
      def add_key(key : JwksKey) : JwksKey
        @mutex.write do
          if kid = key.kid
            @static_keys.reject! { |k| k.kid == kid && k.alg == key.alg }
          end
          @static_keys << key
        end
        key
      end

      # Parses a PEM-encoded public key and registers it as a static verification key.
      def add_pem_public_key(pem : String, alg : String, kid : String? = nil) : JwksKey
        key = JwksKey.from_pem(pem, alg: alg, kid: kid)
        add_key(key)
      end

      # Parses an RFC 7517 JWKS JSON document (`{"keys":[...]}`) and replaces
      # the dynamic key set with the supported RS256/ES256 verification keys.
      def load_jwks_json(json_str : String, now : Time = Time.utc) : Array(JwksKey)
        parsed = self.class.parse_jwks_json(json_str)
        @mutex.write do
          @remote_keys = parsed
          @last_refresh = now
        end
        parsed
      end

      # Fetches the latest JWKS document from `jwks_url` (or the injected `fetcher`)
      # and replaces the cached remote key set.
      def refresh!(now : Time = Time.utc) : Array(JwksKey)
        url = @jwks_url
        raise ArgumentError.new("Cannot refresh JWKS: jwks_url is not configured") unless url

        body = fetch_url(url)
        load_jwks_json(body, now: now)
      end

      # Returns all currently loaded static and cached remote `JwksKey`s.
      def keys : Array(JwksKey)
        @mutex.read { @static_keys + @remote_keys }
      end

      # Returns candidate keys matching `alg` (and `kid` if present), automatically
      # refreshing from `jwks_url` when the TTL has expired or when an unknown `kid`
      # arrives (rate-limited by `min_unknown_kid_refresh_interval`).
      def keys_for(alg : String, kid : String? = nil, now : Time = Time.utc) : Array(JwksKey)
        maybe_refresh_ttl(now)

        matches = filter_keys(alg, kid)
        if matches.empty? && kid && !kid.empty? && @jwks_url
          if try_unknown_kid_refresh(now)
            matches = filter_keys(alg, kid)
          end
        end

        matches
      end

      # Verifies a JWT signature for `alg` (and optional `kid`), refreshing JWKS
      # according to TTL and unknown-`kid` rotation rules.
      def verify(
        alg : String,
        signing_input : String,
        sig_bytes : Bytes,
        kid : String? = nil,
        now : Time = Time.utc,
      ) : Bool
        candidates = keys_for(alg, kid: kid, now: now)
        candidates.any? { |key| key.verify(signing_input, sig_bytes) }
      end

      # Parses RFC 7517 JWKS JSON into `JwksKey` instances (RS256 & ES256).
      def self.parse_jwks_json(json_str : String) : Array(JwksKey)
        root = JSON.parse(json_str).as_h?
        raise ArgumentError.new("Invalid JWKS JSON: expected object") unless root

        keys_arr = root["keys"]?.try(&.as_a?)
        raise ArgumentError.new("Invalid JWKS JSON: missing keys array") unless keys_arr

        result = [] of JwksKey
        keys_arr.each do |entry_any|
          obj = entry_any.as_h?
          next unless obj

          # Skip non-signature keys (e.g. "use": "enc")
          if use = obj["use"]?.try(&.as_s?)
            next unless use == "sig"
          end

          if ops = obj["key_ops"]?.try(&.as_a?)
            next unless ops.any? { |op| op.as_s? == "verify" }
          end

          kty = obj["kty"]?.try(&.as_s?)
          alg = obj["alg"]?.try(&.as_s?)
          kid = obj["kid"]?.try(&.as_s?)

          case kty
          when "RSA"
            next if alg && alg != "RS256"
            n_b64 = obj["n"]?.try(&.as_s?)
            e_b64 = obj["e"]?.try(&.as_s?)
            next unless n_b64 && e_b64
            n_bytes = decode_base64url(n_b64)
            e_bytes = decode_base64url(e_b64)
            spki = Asn1Der.rsa_spki_der(n_bytes, e_bytes)
            result << JwksKey.new(alg: "RS256", kty: "RSA", spki_der: spki, kid: kid)
          when "EC"
            crv = obj["crv"]?.try(&.as_s?)
            next unless crv == "P-256"
            next if alg && alg != "ES256"
            x_b64 = obj["x"]?.try(&.as_s?)
            y_b64 = obj["y"]?.try(&.as_s?)
            next unless x_b64 && y_b64
            x_bytes = decode_base64url(x_b64)
            y_bytes = decode_base64url(y_b64)
            spki = Asn1Der.ec_p256_spki_der(x_bytes, y_bytes)
            result << JwksKey.new(alg: "ES256", kty: "EC", spki_der: spki, kid: kid)
          else
            # Ignore unsupported key types gracefully
          end
        end

        result
      end

      # Decodes an unpadded Base64URL string into raw `Bytes`.
      # Raises `ArgumentError` on invalid Base64URL input.
      def self.decode_base64url(str : String) : Bytes
        padded = case str.bytesize % 4
                 when 2 then "#{str}=="
                 when 3 then "#{str}="
                 when 0 then str
                 else        raise ArgumentError.new("Invalid Base64URL encoding")
                 end
        Base64.decode(padded)
      rescue Base64::Error
        raise ArgumentError.new("Invalid Base64URL encoding")
      end

      # Returns static and cached remote keys matching `alg` (and `kid` when non-empty).
      private def filter_keys(alg : String, kid : String?) : Array(JwksKey)
        @mutex.read do
          all = @static_keys + @remote_keys
          if kid && !kid.empty?
            all.select { |k| k.alg == alg && k.kid == kid }
          else
            all.select { |k| k.alg == alg }
          end
        end
      end

      # Refreshes remote JWKS keys if `#jwks_url` is set and `#refresh_interval` has elapsed.
      private def maybe_refresh_ttl(now : Time) : Nil
        url = @jwks_url
        return unless url

        needs_refresh = @mutex.read do
          last = @last_refresh
          last.nil? || (now - last) >= @refresh_interval
        end
        return unless needs_refresh

        begin
          body = fetch_url(url)
          load_jwks_json(body, now: now)
        rescue ex
          # Keep stale keys if we already have cached keys; propagate if never loaded
          has_any = @mutex.read { !@static_keys.empty? || !@remote_keys.empty? }
          raise ex unless has_any
        end
      end

      # Attempts a rate-limited JWKS refresh triggered by an unrecognized `kid`.
      private def try_unknown_kid_refresh(now : Time) : Bool
        url = @jwks_url
        return false unless url

        allowed = @mutex.write do
          last_unk = @last_unknown_kid_refresh
          if last_unk.nil? || (now - last_unk) >= @min_unknown_kid_refresh_interval
            @last_unknown_kid_refresh = now
            true
          else
            false
          end
        end
        return false unless allowed

        begin
          body = fetch_url(url)
          load_jwks_json(body, now: now)
          true
        rescue
          false
        end
      end

      # Fetches the raw JWKS JSON document from `url` via the custom fetcher or `HTTP::Client`.
      private def fetch_url(url : String) : String
        if custom = @fetcher
          return custom.call(url)
        end

        uri = URI.parse(url)
        client = HTTP::Client.new(uri)
        client.connect_timeout = @http_timeout
        client.read_timeout = @http_timeout
        begin
          response = client.get(uri.request_target)
          unless response.success?
            raise QueryFlow::Error.new("JWKS fetch failed for #{url}: HTTP #{response.status_code}")
          end
          response.body
        ensure
          client.close
        end
      end
    end

    # Static asymmetric JWT (`RS256` / `ES256`) signing helpers producing
    # RFC 7515 compact JWS strings via OpenSSL EVP.
    #
    # ```
    # claims = {"sub" => JSON::Any.new("svc-1"), "tenant_id" => JSON::Any.new("acme")}
    # token = QueryFlow::Security::AsymmetricJwt.sign_rs256(claims, rsa_private_pem, kid: "k1")
    # ```
    module AsymmetricJwt
      # Signs `claims` using `RS256` (RSASSA-PKCS1-v1_5 with SHA-256) and `private_key_pem`.
      def self.sign_rs256(
        claims : Hash(String, JSON::Any),
        private_key_pem : String,
        kid : String? = nil,
      ) : String
        sign("RS256", claims, private_key_pem, kid: kid)
      end

      # Signs `claims` using `ES256` (ECDSA P-256 with SHA-256, IEEE P1363 format) and `private_key_pem`.
      def self.sign_es256(
        claims : Hash(String, JSON::Any),
        private_key_pem : String,
        kid : String? = nil,
      ) : String
        sign("ES256", claims, private_key_pem, kid: kid)
      end

      # Builds and signs a compact JWS string for `alg` (`"RS256"` or `"ES256"`).
      private def self.sign(
        alg : String,
        claims : Hash(String, JSON::Any),
        private_key_pem : String,
        kid : String? = nil,
      ) : String
        header_json = JSON.build do |json|
          json.object do
            json.field "alg", alg
            json.field "typ", "JWT"
            json.field "kid", kid if kid
          end
        end
        payload_json = claims.to_json

        header_b64 = Base64.urlsafe_encode(header_json, padding: false)
        payload_b64 = Base64.urlsafe_encode(payload_json, padding: false)
        signing_input = "#{header_b64}.#{payload_b64}"

        raw_sig = evp_sign_sha256(signing_input, private_key_pem)
        jwt_sig = alg == "ES256" ? Asn1Der.der_to_p1363(raw_sig, 32) : raw_sig
        sig_b64 = Base64.urlsafe_encode(jwt_sig, padding: false)
        "#{signing_input}.#{sig_b64}"
      end

      # Signs `signing_input` with SHA-256 using the PEM-encoded private key via OpenSSL EVP.
      private def self.evp_sign_sha256(signing_input : String, private_key_pem : String) : Bytes
        pem_slice = private_key_pem.to_slice
        bio = LibCryptoJwks.bio_new_mem_buf(pem_slice.to_unsafe.as(Void*), pem_slice.size.to_i32)
        raise ArgumentError.new("Failed to allocate OpenSSL BIO for private key") if bio.null?

        pkey = Pointer(Void).null
        ctx = LibCryptoJwks::EVP_MD_CTX.null
        begin
          pkey = LibCryptoJwks.pem_read_bio_private_key(bio, nil, nil, nil)
          raise ArgumentError.new("Failed to parse PEM private key") if pkey.null?

          ctx = LibCryptoJwks.evp_md_ctx_new
          raise QueryFlow::Error.new("Failed to allocate EVP_MD_CTX") if ctx.null?

          md = LibCryptoJwks.evp_sha256
          if LibCryptoJwks.evp_digest_sign_init(ctx, nil, md, nil, pkey) != 1
            raise QueryFlow::Error.new("EVP_DigestSignInit failed")
          end

          input_slice = signing_input.to_slice
          if LibCryptoJwks.evp_digest_sign_update(ctx, input_slice.to_unsafe.as(Void*), input_slice.size.to_u64) != 1
            raise QueryFlow::Error.new("EVP_DigestSignUpdate failed")
          end

          sig_len = 0_u64
          if LibCryptoJwks.evp_digest_sign_final(ctx, Pointer(UInt8).null, pointerof(sig_len)) != 1 || sig_len == 0_u64
            raise QueryFlow::Error.new("EVP_DigestSignFinal size query failed")
          end

          buf = Bytes.new(sig_len.to_i32)
          if LibCryptoJwks.evp_digest_sign_final(ctx, buf.to_unsafe, pointerof(sig_len)) != 1
            raise QueryFlow::Error.new("EVP_DigestSignFinal failed")
          end

          buf[0, sig_len.to_i32]
        ensure
          LibCryptoJwks.evp_md_ctx_free(ctx) unless ctx.null?
          LibCryptoJwks.evp_pkey_free(pkey) unless pkey.null?
          LibCryptoJwks.bio_free(bio)
        end
      end
    end
  end
end
