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
var cached_args: bool = false;
var cached_argc: i64 = 0;
var cached_path: u8[>..] = [];
var cached_port: i64 = -1;
var cached_budget: i64 = -1;
var cached_cancel0: i64 = -1;

fn init_args() {
    if cached_args { return; }
    cached_argc = arg_count();
    arg(1, cached_path);
    cached_port = option_uncached(4, 65535);
    cached_budget = option_uncached(5, 30000);
    cached_cancel0 = if cached_argc == 25 || cached_argc == 26 { option_uncached(9, 2147483647) } else { option_uncached(6, 2147483647) };
    cached_args = true;
}

fn trust(mode: const u8[:], lease: const ddtcp::Lease&) -> bool {
    init_args();
    if mode == "goose-installed" || mode == "goose-bundle" {
        return trustsource::refresh(snapshot, source_key, cached_path[..], mode == "goose-installed");
    }
    if mode == "goose-managed" {
        var encoded: u8[>..] = [];
        var signer: u8[>..] = [];
        arg(3, encoded);
        if !lease.enabled || encoded.len != 88 || !base64::decode(signer, encoded[..]) { return false; }
        return publication::refresh(snapshot, source_key, verified, cached_path[..], signer[..], lease.owner);
    }
    if mode == "goose-debian" { return trustsource::refresh(snapshot, source_key, "", true, "debian", cached_path[..]); }
    if mode == "goose-rhel" { return trustsource::refresh(snapshot, source_key, "", true, "rhel", cached_path[..]); }
    snapshot = trustsource::Snapshot {};
    source_key.clear();
    var der: u8[>..] = [];
    if !read_file(cached_path[..], der) { return false; }
    let pool, ok = x509::pool_of(der[..]);
    if !ok || x509::pool_len(pool) == 0 { return false; }
    snapshot.pool = copy(pool);
    return true;
}

fn option_uncached(index: i64, limit: i64) -> i64 {
    var value: u8[>..] = [];
    arg(index, value);
    return http1::length(value[..], 10, limit);
}

fn option(index: i64, limit: i64) -> i64 {
    init_args();
    if index == 4 && limit == 65535 { return cached_port; }
    if index == 5 && limit == 30000 { return cached_budget; }
    return option_uncached(index, limit);
}

fn generation_watch() -> i64 {
    // The restored server inherits its watch on stdin. The managed
    // controller has a separate command channel and passes the watch last.
    init_args();
    if cached_argc == 24 { return 0; }
    if cached_argc == 25 { return -1; } // D9 without external admission
    assert(cached_argc == 26);
    let fd = option_uncached(25, 2147483647);
    assert(fd >= 3);
    return fd;
}

fn cancel_fd(slot: i64) -> i64 {
    init_args();
    if slot == 0 { return cached_cancel0; }
    if (cached_argc == 25 || cached_argc == 26) && slot > 0 && slot < 16 { return option_uncached(9 + slot, 2147483647); }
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
