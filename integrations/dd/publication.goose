// Authenticated managed Debian generation, version 1. Only a trusted
// controller can provide the key, publication head and realm assignment.
namespace publication;
import std;
import ascii;
import os;
import binary;
import http1;
import ec;
import sha256;
import trust;

// Trusted UTC sample from the admission controller. Never substitute
// the sample for the TLS verifier's clock. Require both to agree.
fn timely(sample: i64, now: i64) -> bool {
    return sample > 0 && now >= sample && now - sample <= 30;
}

struct Head {
    sample: i64 = 0,
    epoch: i64 = 0,
    pin: u8[32] = [0; 32],
}

struct Owner {
    realm: i64 = 0,
    head: Head = Head {},
    rules: u8[..4096] = [],
}

struct Verified {
    signer: u8[..65] = [],
    head: Head = Head {},
}

fn same(a: const Head&, b: const Head&) -> bool {
    return a.epoch == b.epoch && a.pin[..] == b.pin[..];
}

// A deliberately small subset of DD rules. No wildcard and no DNS
// suffixes. Check even the entries outside this invocation's realm.
fn allowed_rules(rules: const u8[:]) -> bool {
    if rules.len == 0 || rules.len > 4096 { return false; }
    var pos = 0;
    while pos < rules.len {
        let colon = find_byte(rules, ':', pos);
        let end = find_byte(rules, '\n', pos);
        if colon <= pos || end <= colon + 1 || rules[colon+1] == '0' ||
           !http1::valid_host(rules[pos..colon]) ||
           http1::length(rules[colon+1..end], 10, 65535) <= 0 { return false; }
        pos = end + 1;
    }
    return true;
}

// Return the start of the signed PEM bytes, or -1. The canonical table
// has strictly increasing positive realm IDs and length-prefixed rules.
fn authorize(body: const u8[:], owner: const Owner&, now: i64) -> i64, i64, i64 {
    if body.len < 40 || body[..8] != "DDCAv01\n" { return -1, 0, 0; }
    let epoch, _ = binary::read_i64le(body, 8);
    let first, _ = binary::read_i64le(body, 16);
    let end, _ = binary::read_i64le(body, 24);
    let count, _ = binary::read_i64le(body, 32);
    if epoch <= 0 || epoch != owner.head.epoch || first <= 0 || first > now ||
       end <= now || end - first > 86400 || count <= 0 || count > 16 { return -1, 0, 0; }
    var pos = 40;
    var previous = 0;
    var found = false;
    for _ in count {
        if body.len - pos < 16 { return -1, 0, 0; }
        let realm, _ = binary::read_i64le(body, pos);
        let n, _ = binary::read_i64le(body, pos + 8);
        pos += 16;
        if realm <= previous || n <= 0 || n > 4096 || n > body.len - pos { return -1, 0, 0; }
        previous = realm;
        let rules = body[pos..pos+n];
        if !allowed_rules(rules) { return -1, 0, 0; }
        if realm == owner.realm { found = rules == owner.rules[..]; }
        pos += n;
    }
    if !found || pos >= body.len { return -1, 0, 0; }
    return pos, first, end - 1;
}

fn load(s: trustsource::Snapshot&, key: u8[>..]&, verified: Verified&,
        dir: const u8[:], signer: const u8[:], owner: const Owner&) -> bool {
    if signer.len != 65 || signer[0] != 4 || dir.len == 0 || dir.len > 4095 ||
       owner.realm <= 0 || owner.head.epoch <= 0 { return false; }
    var bytes: u8[>..] = [];
    if !trustsource::read_source(dir, "managed.bin", bytes) || bytes.len < 2 { return false; }
    return validate(s, key, verified, bytes[..], signer, owner);
}

fn validate(s: trustsource::Snapshot&, key: u8[>..]&, verified: Verified&,
            bytes: const u8[:], signer: const u8[:], owner: const Owner&) -> bool {
    if bytes.len < 2 || bytes.len > trustsource::MAX_PEM || signer.len != 65 || signer[0] != 4 ||
       !timely(owner.head.sample, time_ns()/1000000000) { return false; }
    let split = 1 + (bytes[0] as i64);
    if split < 9 || split > 73 || split >= bytes.len { return false; }
    let body = bytes[split..];
    let now = time_ns() / 1000000000;
    let pos, first, last = authorize(body, owner, now);
    if pos < 0 { return false; }
    // Exact byte equality under the same signer and independently pinned
    // head is the only cache hit. Realm authorization above is never cached.
    if same(verified.head, owner.head) && signer == verified.signer[..] &&
       key[..] == bytes[..] && now >= s.loaded && now <= s.reuse_until {
        return trustsource::current(s, now);
    }
    let pin = bignum::sha256(bytes[..]);
    if pin[..] != owner.head.pin[..] { return false; }
    let curve = bignum::p256();
    let sig, valid = bignum::ecdsa_sig_from_der(curve, bytes[1..split]);
    if !valid || !bignum::ecdsa_verify(curve, signer, body, sig[..]) { return false; }

    var next = trustsource::Snapshot { installed: true, generation: s.generation + 1, loaded: now,
                                       reuse_until: last, valid_from: first, valid_until: last, .. };
    if !trustsource::parse_bundle(body[pos..], now, next) { return false; }
    let ready = time_ns() / 1000000000;
    if ready < now || !timely(owner.head.sample, ready) || !trustsource::current(next, ready) { return false; }
    verified.signer.clear();
    verified.signer.append(signer);
    verified.head = owner.head;
    key.clear();
    key.append(bytes);
    s = copy(next);
    return true;
}

fn refresh(s: trustsource::Snapshot&, key: u8[>..]&, verified: Verified&,
           dir: const u8[:], signer: const u8[:], owner: const Owner&) -> bool {
    if load(s, key, verified, dir, signer, owner) { return true; }
    let previous = s.generation;
    s = trustsource::Snapshot { generation: previous, .. };
    key.clear();
    verified = Verified {};
    return false;
}
