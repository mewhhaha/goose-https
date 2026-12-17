// Dedicated serial test host. The supervisor owns one fixed realm and grant.
import std;
import os;
import binary;
import https;
import worker_tcp;
import worker_entry;
import fallback;

fn main() {
    // Deterministic boundary checks leave the clock and verifier untouched.
    let sample = ddtcp::Lease { observed: 10, cutoff: 100, .. };
    assert(ddtcp::within_window(sample, 10, 99, 10, 10));
    assert(!ddtcp::within_window(sample, 9, 99, 11, 11));
    assert(!ddtcp::within_window(sample, 11, 99, 10, 11));
    assert(!ddtcp::within_window(sample, 11, 99, 11, 10));
    assert(!ddtcp::within_window(sample, 10, 100, 11, 11));
    var rules: u8[>..] = [];
    arg(2, rules);
    var c = https::Client {};
    var lease = ddtcp::Lease { enabled: true, .. };
    loop {
        var frame: u8[>..] = [];
        if !ddhost::exact(frame, 4) { break; }
        let size, ok = binary::read_u32le(frame[..], 0);
        assert(ok && size > 0 && size <= 65536);
        var pay: u8[>..] = [];
        assert(ddhost::exact(pay, size as i64));
        var reply: u8[>..] = [];
        transfer_one(c, lease, 0, pay[..], rules[..], reply);
        // Drop the lease even on pre-dispatch policy rejection.
        if reply.len < 9 || reply[..9] != "{\"status\"" { ddtcp::release(lease, c); }
        frame.clear();
        binary::write_u32le(frame, reply.len as u32);
        write_stdout(frame[..]);
        write_stdout(reply[..]);
        flush_stdout();
    }
    ddtcp::release(lease, c);
}
