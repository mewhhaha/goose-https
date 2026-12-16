// A preconnected test transport, scoped to a single worker invocation.
// The parent wakes a blocked read on cancellation or deadline expiry.
namespace ddhost;
import std;
import os;
import fixture;
import https;

fn trust(roots: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    arg(1, path);
    return read_file(path[..], roots);
}

fn drive(c: https::Client&, out: u8[>..]&, timeout_ms: i64, slot: i64, error: u8[>..]&) -> bool {
    assert(slot == 0);
    var mode: u8[>..] = [];
    arg(4, mode);
    let budget = if mode[..] == "timeout" { min(timeout_ms, 500) } else { timeout_ms };
    let deadline = clock_ns() + budget * 1000000;
    var buf: u8[18437] = [0; 18437];
    while https::active(c) {
        if out.len > 0 { transmit(out[..]); out.clear(); }
        let n = receive(buf);
        let expired = clock_ns() >= deadline;
        if expired || (n == 0 && mode[..] == "cancel") {
            https::stop(c, true);
            assert(c.state == https::CANCELLED);
            if expired { error.append("timeout"); } else { error.append("cancelled"); }
            return false;
        }
        if n == 0 { https::stop(c, false); break; }
        https::feed(c, buf[..n], out);
    }
    if out.len > 0 { transmit(out[..]); }
    return true;
}
