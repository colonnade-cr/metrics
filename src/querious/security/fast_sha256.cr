require "openssl/lib_crypto"

lib LibCrypto
  struct MetricsSHA256Ctx
    h : UInt32[8]
    nl : UInt32
    nh : UInt32
    data : UInt32[16]
    num : UInt32
    md_len : UInt32
  end

  fun metrics_sha256_init = SHA256_Init(c : Void*) : Int32
  fun metrics_sha256_update = SHA256_Update(c : Void*, data : Void*, len : LibC::SizeT) : Int32
  fun metrics_sha256_final = SHA256_Final(md : UInt8*, c : Void*) : Int32
  fun metrics_sha256 = SHA256(d : UInt8*, n : LibC::SizeT, md : UInt8*) : UInt8*
end
