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

fn trust(roots: u8[>..]&, mode: const u8[:]) -> bool {
    var path: u8[>..] = [];
    arg(1, path);
    if mode == "goose-installed" { return trustsource::load(path[..], roots, true); }
    if mode == "goose-bundle" { return trustsource::load(path[..], roots); }
    return read_file(path[..], roots);
}

fn option(index: i64, limit: i64) -> i64 {
    var value: u8[>..] = [];
    arg(index, value);
    return http1::length(value[..], 10, limit);
}

fn cancel_fd(slot: i64) -> i64 {
    if arg_count() == 25 && slot >= 0 && slot < 16 { return option(9 + slot, 2147483647); }
    if slot == 0 { return option(6, 2147483647); }
    return -1;
}

fn drive(body: coding::Content&, c: https::Client&, out: u8[>..]&, timeout_ms: i64, slot: i64, error: u8[>..]&) -> bool {
    if !https::active(c) { return true; }
    let port = option(4, 65535);
    let budget = min(timeout_ms, option(5, 30000));
    let cancel = cancel_fd(slot);
    if port <= 0 || budget <= 0 || cancel < 3 {
        https::stop(c, true);
        error.append("invalid host configuration");
        return false;
    }
    return ddtcp::exchange(body, c, out, linux::LOOPBACK, port, cancel, budget, error);
}
