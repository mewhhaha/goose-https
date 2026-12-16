// Test host only. The peer gets opaque records. The library uses no I/O callbacks.
import std;
import os;
import https;

extern fn options(index: i64, buf: u8[:]) -> i64 = "fixture_option";
extern fn receive(buf: u8[:]) -> i64 = "fixture_read";
extern fn transmit(data: const u8[:]) = "fixture_write";

fn main() {
    var roots: u8[4096] = [0; 4096];
    var host: u8[253] = [0; 253];
    let nr = options(0, roots);
    let nh = options(1, host);
    var c = https::Client {};
    var out: u8[>..] = [];
    https::start(c, host[..nh], 8443, roots[..nr], "POST", "/check?q=1", "X-Test: goose\r\n", "a\x00b", out);
    if host[..nh] == "cancel.test" {
        assert(c.state == https::HANDSHAKE && out.len > 0);
        out.clear();
        assert(https::stop(c, true) == https::CANCELLED);
        assert(https::feed(c, "late input", out) == https::CANCELLED);
        assert(out.len == 0 && c.pending.len == 0);
        print("ok cancelled before first write");
        return;
    }
    var buf: u8[97] = [0; 97];
    while https::active(c) {
        if out.len > 0 { transmit(out[..]); out.clear(); }
        let n = receive(buf);
        if n <= 0 { https::stop(c, false); break; }
        https::feed(c, buf[..n], out);
    }
    if out.len > 0 { transmit(out[..]); }
    print(c.state);
    print(c.conn.error);
    if c.state == https::COMPLETE {
        print(c.response.status);
        write_stdout(c.response.headers[..]);
        write_stdout("\r\n");
        write_stdout(c.response.body[..]);
    }
}
