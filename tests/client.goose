// Test host only. The peer gets opaque records. The library uses no I/O callbacks.
import std;
import os;
import https;
import tls;

import fixture;

fn number(n: i64) {
    var digits: u8[>..] = [];
    format_int(digits, n);
    digits.push('\n');
    report(digits[..]);
}

fn main() {
    var roots: u8[4096] = [0; 4096];
    var host: u8[253] = [0; 253];
    let nr = options(0, roots);
    let nh = options(1, host);
    var c = https::Client {};
    var out: u8[>..] = [];
    let mode = host[..nh];
    let probe = mode == "split" || mode == "coalesce" || mode == "tamper";
    let name = if probe { "fixture.test" } else { mode };
    https::start(c, name, 8443, roots[..nr], "POST", "/check?q=1", "X-Test: goose\r\n", "a\x00b", out);
    if host[..nh] == "cancel.test" {
        assert(c.state == https::HANDSHAKE && out.len > 0);
        out.clear();
        assert(https::stop(c, true) == https::CANCELLED);
        assert(https::feed(c, "late input", out) == https::CANCELLED);
        assert(out.len == 0 && c.pending.len == 0);
        report("ok cancelled before first write\n");
        return;
    }
    var buf: u8[18437] = [0; 18437];
    while https::active(c) {
        if out.len > 0 { transmit(out[..]); out.clear(); }
        var n = receive(buf);
        if n <= 0 { https::stop(c, false); break; }
        if probe && c.state == https::READING {
            if mode == "split" {
                for i in n { https::feed(c, buf[i..i+1], out); }
                continue;
            }
            let more = receive(buf[n..]);
            assert(more > 0);
            n += more;
            if mode == "tamper" { buf[n-1] ^= 1; }
        }
        https::feed(c, buf[..n], out);
        if mode == "tamper" && c.state == https::TLS_ERROR {
            assert(c.conn.wiped && c.conn.alert == tls::ALERT_BAD_RECORD_MAC);
            assert(c.response.body.len == 0 && c.response.status == 0);
        }
    }
    if out.len > 0 { transmit(out[..]); }
    number(c.state);
    number(c.conn.error);
    if c.state == https::COMPLETE {
        number(c.response.status);
        report(c.response.headers[..]);
        report("\r\n");
        report(c.response.body[..]);
    }
}
