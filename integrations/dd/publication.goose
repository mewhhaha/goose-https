// Authenticated managed Debian generation, versions 1 and 2. Only a trusted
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

// Only v2 binds a policy to a permanent JS deployment. Keep the signed
// table in the verified snapshot. No caller can supply its own policy ID.
struct Assignment {
    realm: i64 = 0,
    name: u8[..63] = [],
    rules_hash: u8[32] = [0;32],
    releases: u8[..256] = [],
}

struct Verified {
    assignments: Assignment[..16] = [],
    signer: u8[..65] = [],
    head: Head = Head {},
}

fn same(a: const Head&, b: const Head&) -> bool {
    return a.epoch == b.epoch && a.pin[..] == b.pin[..];
}

// A deliberately small subset of DD rules. No wildcard and no DNS
// suffixes. Require canonical lowercase hostnames and unique host:port lines.
// Check even the entries outside this invocation's realm.
fn allowed_rules(rules: const u8[:]) -> bool {
    if rules.len == 0 || rules.len > 4096 { return false; }
    var pos = 0;
    while pos < rules.len {
        let colon = find_byte(rules, ':', pos);
        let end = find_byte(rules, '\n', pos);
        if colon <= pos || end <= colon + 1 || rules[colon+1] == '0' ||
           !http1::valid_host(rules[pos..colon]) ||
           http1::length(rules[colon+1..end], 10, 65535) <= 0 { return false; }
        for c in rules[pos..colon] {
            if c >= 'A' && c <= 'Z' { return false; }
        }
        let line = rules[pos..end];
        var prev = 0;
        while prev < pos {
            let pend = find_byte(rules, '\n', prev);
            if rules[prev..pend] == line { return false; }
            prev = pend + 1;
        }
        pos = end + 1;
    }
    return true;
}

// Return the start of the signed PEM bytes, or -1. The canonical table
// has strictly increasing positive realm IDs and length-prefixed rules.
fn worker_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 || name[0] == '-' || name[name.len-1] == '-' { return false; }
    for c in name {
        if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' { return false; }
    }
    return true;
}

fn deployment_policy(verified: const Verified&, name: const u8[:], rules: const u8[:],
                     source: const u8[:], config: const u8[:]) -> i64 {
    if source.len == 0 || source.len > 65536 || config.len == 0 || config.len > 4096 ||
       rules.len == 0 || rules.len > 4096 { return 0; }
    for grant in verified.assignments {
        if grant.name[..] != name { continue; }
        let policy = bignum::sha256(rules);
        if policy[..] != grant.rules_hash[..] { return 0; }
        let code = bignum::sha256(source);
        let cfg = bignum::sha256(config);
        var frame: u8[..72] = [];
        frame.append("DDJSv01\n");
        frame.append(code[..]);
        frame.append(cfg[..]);
        let digest = bignum::sha256(frame[..]);
        for i in grant.releases.len/32 {
            if grant.releases[i*32..i*32+32] == digest[..] { return grant.realm; }
        }
        return 0;
    }
    return 0;
}

fn authorize(body: const u8[:], owner: const Owner&, now: i64,
             grants: Assignment[>..]&) -> i64, i64, i64 {
    if body.len < 40 { return -1, 0, 0; }
    let bound = body[..8] == "DDCAv02\n";
    if !bound && body[..8] != "DDCAv01\n" { return -1, 0, 0; }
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
        if bound {
            if pos >= body.len { return -1,0,0; }
            let size = body[pos] as i64;
            pos += 1;
            if size >= body.len-pos { return -1,0,0; }
            let name = body[pos..pos+size];
            if !worker_name(name) { return -1,0,0; }
            for other in grants {
                if other.name[..] == name { return -1,0,0; }
            }
            pos += size;
            let versions = body[pos] as i64;
            pos += 1;
            if versions < 1 || versions > 8 || versions*32 > body.len-pos { return -1,0,0; }
            var grant = Assignment { realm:realm, rules_hash:bignum::sha256(rules), .. };
            grant.name.append(name);
            for i in versions {
                let digest = body[pos..pos+32];
                for j in i {
                    if grant.releases[j*32..j*32+32] == digest { return -1,0,0; }
                }
                grant.releases.append(digest);
                pos += 32;
            }
            grants.push(grant);
        }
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

// Validate an artifact without mutating s/key/verified on failure; callers
// reusing state across epochs must call refresh() or pass fresh locals.
fn validate(s: trustsource::Snapshot&, key: u8[>..]&, verified: Verified&,
            bytes: const u8[:], signer: const u8[:], owner: const Owner&) -> bool {
    if bytes.len < 2 || bytes.len > trustsource::MAX_PEM || signer.len != 65 || signer[0] != 4 ||
       !timely(owner.head.sample, time_ns()/1000000000) { return false; }
    let split = 1 + (bytes[0] as i64);
    if split < 9 || split > 73 || split >= bytes.len { return false; }
    let body = bytes[split..];
    let now = time_ns() / 1000000000;
    var grants: Assignment[>..] = [];
    let pos, first, last = authorize(body, owner, now, grants);
    if pos < 0 { return false; }
    // Exact byte equality under the same signer and independently pinned
    // head is the only cache hit. Realm authorization above is never cached.
    if same(verified.head, owner.head) && signer == verified.signer[..] &&
       key[..] == bytes[..] && now >= s.loaded && now <= s.reuse_until {
        s.checked_at = now;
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
    next.checked_at = ready;
    verified.signer.clear();
    verified.signer.append(signer);
    verified.head = owner.head;
    verified.assignments.clear();
    verified.assignments.append(grants[..]);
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
