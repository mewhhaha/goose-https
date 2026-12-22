// Typed DD provider for a disposable, trusted isolate only. The caller owns
// disjoint, bounded input and output. No key registry or cross-call state.
namespace ddevp;
import std;
import os;
import linux.poll;
import hmac;
import gcm;
import kdf;

let MAX_FRAME: i64 = 65536;
let MAX_DERIVED: i64 = 16320;
let MAX_PBKDF_WORK: i64 = 16384;

fn erase(data: u8[:]) {
    for &b in data { b = 0; }
}

fn discard(data: u8[>..]&) {
    erase(data[..]);
    data.clear();
}

fn allowed(watch: i64, deadline: i64) -> bool {
    return watch >= 3 && linux::wait_one(watch,linux::READ,0) == 0 && clock_ns() < deadline;
}

fn bits(id: i64) -> i64 {
    match id {
        1 => { return 160; },
        2 => { return 256; },
        3 => { return 384; },
        4 => { return 512; },
        _ => { return 0; },
    }
}

// Only copy a complete result. Overwrite adapter-owned staging bytes on
// success and failure. No claim about GC, registers or primitive internals.
fn store(out: u8[:], tmp: u8[>..]&, ok: bool) -> bool {
    let complete = ok && out.len == tmp.len;
    if complete { copy_from(out,tmp[..]); }
    discard(tmp);
    return complete;
}

fn digest(id: i64, data: const u8[:], out: u8[:]) -> bool {
    erase(out);
    let hash = bits(id);
    if hash == 0 || out.len != hash/8 || data.len > MAX_FRAME { return false; }
    var tmp = bignum::hash_bits(hash,data);
    return store(out,tmp,true);
}

fn hmac(id: i64, key: const u8[:], data: const u8[:], out: u8[:]) -> bool {
    erase(out);
    let hash = bits(id);
    if hash == 0 || out.len != hash/8 || key.len + data.len > MAX_FRAME { return false; }
    var tmp = bignum::hmac(hash,key,data);
    return store(out,tmp,true);
}

fn erase_gcm(g: bignum::AesGcm&) {
    g.aes.rounds = 0;
    for i in 120 { g.aes.sk[i] = 0; }
    for i in 240 { g.aes.rk[i] = 0; }
    g.h1 = 0;
    g.h0 = 0;
    for i in 16 { g.h_be[i] = 0; }
    g.has_sk = false;
}

// Bounded WebCrypto AES-GCM contract (DD_ABI.md#d31-bounded-webcrypto-provider):
// accepts 16- or 32-byte keys (AES-192 rejected) and 12-byte IVs only.
// 4- and 8-byte tags are admitted for WebCrypto compatibility; callers must
// enforce NIST SP 800-38D Appendix C per-key invocation limits because this
// stateless provider holds no cross-call counter.
fn gcm(encrypt: i64, tag_bytes: i64, key: const u8[:], iv: const u8[:], aad: const u8[:],
       data: const u8[:], out: u8[:]) -> bool {
    erase(out);
    if !bignum::gcm_valid_tag_size(tag_bytes) || (key.len != 16 && key.len != 32) || iv.len != 12 ||
       aad.len + data.len > MAX_FRAME || out.len > MAX_FRAME { return false; }
    if encrypt == 1 {
        if data.len + tag_bytes != out.len { return false; }
        var g = bignum::gcm_init(key);
        copy_from(out[..data.len],data);
        var tag = bignum::gcm_encrypt(g,iv,aad,out[..data.len]);
        copy_from(out[data.len..],tag[..tag_bytes]);
        erase(tag[..]);
        erase_gcm(g);
        return true;
    }
    if encrypt != 0 || data.len != out.len + tag_bytes { return false; }
    var g = bignum::gcm_init(key);
    // The primitive authenticates ciphertext before decrypting in place
    // and clears the destination on failure.
    copy_from(out,data[..out.len]);
    let ok = bignum::gcm_decrypt_with_tag_size(g,iv,aad,out,data[out.len..],tag_bytes);
    erase_gcm(g);
    return ok;
}

fn pbkdf2(id: i64, rounds: i64, key: const u8[:], salt: const u8[:], out: u8[:]) -> bool {
    erase(out);
    let hash = bits(id);
    if hash == 0 || rounds < 1 || rounds > MAX_PBKDF_WORK || key.len + salt.len > MAX_FRAME ||
       out.len < 1 || out.len > MAX_DERIVED { return false; }
    let blocks = (out.len-1)/(hash/8)+1;
    if blocks*rounds > MAX_PBKDF_WORK || blocks*salt.len > 262144 { return false; }
    var tmp = bignum::pbkdf2(hash,key,salt,rounds,out.len);
    return store(out,tmp,true);
}

fn hkdf(id: i64, key: const u8[:], salt: const u8[:], info: const u8[:], out: u8[:]) -> bool {
    erase(out);
    let hash = bits(id);
    if hash < 256 || key.len + salt.len + info.len > MAX_FRAME || info.len > 1024 ||
       out.len < 1 || out.len > 255*(hash/8) { return false; }
    var tmp = bignum::hkdf(hash,salt,key,info,out.len);
    return store(out,tmp,true);
}
