// Trusted host for one active DD transfer. The physical route and cancel
// descriptor are supervisor options. Neither comes from the request JSON.
namespace ddhost;
import std;
import os;
import https;
import http1;
import worker_tcp;
import content;
import linux.tcp;
import trust;
import publication;
import base64;
import pool;

// Each Linux worker has independent linear memory and handles one job at a time.
var snapshot = trustsource::Snapshot {};
var verified = publication::Verified {};
var source_key: u8[>..] = [];

fn trust(mode: const u8[:], lease: const ddtcp::Lease&) -> bool {
    var path: u8[>..] = [];
    arg(1, path);
    if mode == "goose-managed" {
        var encoded: u8[>..] = [];
        var signer: u8[>..] = [];
        arg(3, encoded);
        if !lease.enabled || encoded.len != 88 || !base64::decode(signer, encoded[..]) { return false; }
        return publication::refresh(snapshot, source_key, verified, path[..], signer[..], lease.owner);
    }
    if mode == "goose-debian" { return trustsource::refresh(snapshot, source_key, "", true, "debian", path[..]); }
    if mode == "goose-rhel" { return trustsource::refresh(snapshot, source_key, "", true, "rhel", path[..]); }
    if mode == "goose-installed" || mode == "goose-bundle" {
        return trustsource::refresh(snapshot, source_key, path[..], mode == "goose-installed");
    }
    snapshot = trustsource::Snapshot {};
    source_key.clear();
    var der: u8[>..] = [];
    if !read_file(path[..], der) { return false; }
    let pool, ok = x509::pool_of(der[..]);
    if !ok || x509::pool_len(pool) == 0 { return false; }
    snapshot.pool = copy(pool);
    return true;
}

fn option(index: i64, limit: i64) -> i64 {
    var value: u8[>..] = [];
    arg(index, value);
    return http1::length(value[..], 10, limit);
}

fn generation_watch() -> i64 {
    // The restored server inherits its watch on stdin. The managed
    // controller has a separate command channel and passes the watch last.
    if arg_count() == 24 { return 0; }
    if arg_count() == 25 { return -1; } // D9 without external admission
    assert(arg_count() == 26);
    let fd = option(25, 2147483647);
    assert(fd >= 3);
    return fd;
}

fn cancel_fd(slot: i64) -> i64 {
    if (arg_count() == 25 || arg_count() == 26) && slot >= 0 && slot < 16 { return option(9 + slot, 2147483647); }
    if slot == 0 { return option(6, 2147483647); }
    return -1;
}

fn drive(lease: ddtcp::Lease&, body: coding::Content&, c: https::Client&, out: u8[>..]&, timeout_ms: i64, slot: i64, error: u8[>..]&) -> bool {
    if !https::active(c) { return true; }
    let port = option(4, 65535);
    let budget = min(timeout_ms, option(5, 30000));
    let cancel = cancel_fd(slot);
    if port <= 0 || budget <= 0 || cancel < 3 {
        https::stop(c, true);
        error.append("invalid host configuration");
        return false;
    }
    return ddtcp::exchange(lease, body, c, out, linux::LOOPBACK, port, cancel, budget, error);
}
