// Fixed public vectors only. Negative conformance checks are outside all clocks.
import std;
import os;
import binary;
import ec;
import pv_ec;
import gcm;

fn verify(optimized: bool, key: const u8[:], digest: const u8[:], der: const u8[:]) -> bool {
    let curve = bignum::p256();
    let raw, ok = bignum::ecdsa_sig_from_der(curve,der);
    if !ok { return false; }
    if optimized {
        let candidate = publicverify::p256();
        return publicverify::ecdsa_verify_digest(candidate,key,digest,raw);
    }
    return bignum::ecdsa_verify_digest(curve,key,digest,raw);
}

fn signatures(frame: const u8[:], times: u8[>..]&) {
    let optimized = frame[0] == 2;
    let key = frame[1..66];
    let digest = frame[66..98];
    let der = frame[98..];
    assert(!verify(optimized,key,digest,der[..der.len-1]));
    var wrong: u8[>..] = [];
    wrong.append(digest);
    wrong[0] ^= 1;
    assert(!verify(optimized,key,wrong[..],der));
    for _ in 25 {
        let tick = clock_ns();
        let ok = verify(optimized,key,digest,der);
        let ns = clock_ns()-tick;
        assert(ok && ns > 0);
        binary::write_u64le(times, ns as u64);
    }
}

fn records(frame: const u8[:], times: u8[>..]&) {
    var key: u8[32] = [0;32];
    var nonce: u8[12] = [0;12];
    for i in key.len { key[i] = i as u8; }
    for i in nonce.len { nonce[i] = (32+i) as u8; }
    let g = bignum::gcm_init(key);
    let aad = "\x17\x03\x03\x40\x11";
    let encrypted = frame[1..16386];
    let tag = frame[16386..];
    var plain: u8[16385] = [0;16385];
    for i in 16384 { plain[i] = (i%256) as u8; }
    plain[16384] = 23;
    // Run both failure cases without measurement and require erasure.
    for index in [8192,16385] {
        var changed: u8[>..] = [];
        changed.append(frame[1..]);
        changed[index] ^= 1;
        var body: u8[>..] = [];
        body.append(changed[..16385]);
        assert(!bignum::gcm_decrypt(g,nonce,aad,body[..],changed[16385..]));
        for b in body { assert(b == 0); }
    }
    for _ in 25 {
        let tick = clock_ns();
        var body: u8[>..] = [];
        body.append(encrypted);
        let ok = bignum::gcm_decrypt(g,nonce,aad,body[..],tag);
        let ns = clock_ns()-tick;
        assert(ok && body[..] == plain[..] && ns > 0);
        binary::write_u64le(times, ns as u64);
    }
}

fn main() {
    var input: u8[>..] = [];
    loop {
        var part: u8[>..] = [];
        if !read_stdin(part,4096) { break; }
        assert(part.len > 0 && input.len + part.len <= 16402);
        input.append(part[..]);
    }
    var times: u8[>..] = [];
    if input.len == 16402 && input[0] == 0 {
        records(input[..],times);
    } else {
        assert(input.len == 170 && (input[0] == 1 || input[0] == 2));
        signatures(input[..],times);
    }
    write_stdout(times[..]);
    flush_stdout();
}
