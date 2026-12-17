// Same little-endian pipe format as transport.c. Inputs are the trusted
// benchmark controller's fixed DD request, after policy/JSON processing.
import std;
import os;
import binary;
import worker_http;
import https;
import worker_tcp;
import fallback;

fn size(frame: const u8[:], offset: i64, limit: i64) -> i64 {
    let n, ok = binary::read_u32le(frame, offset);
    assert(ok && n as i64 <= limit);
    return n as i64;
}

fn transfer(frame: const u8[:], c: https::Client&, lease: ddtcp::Lease&) {
    var req = client::Request { timeout_ms: size(frame, 0, 30000), follow: false, cancel_slot: 0 };
    var method: u8[>..] = [];
    var url: u8[>..] = [];
    var body: u8[>..] = [];
    assert(ddhost::exact(method, size(frame, 4, 16)));
    assert(ddhost::exact(url, size(frame, 8, 16384)));
    assert(ddhost::exact(req.headers, size(frame, 12, 65536)));
    assert(ddhost::exact(body, size(frame, 16, 8388608)));
    assert(url[..] == "https://fixture.test:8443/check?q=1");
    var res = client::Response {};
    let ok = if lease.enabled {
        client::dispatch(req, method[..], url[..], body[..], res, c, lease)
    } else { client::send(req, method[..], url[..], body[..], res) };
    if !ok {
        write_stderr(res.error[..]);
        exit(1);
    }
    var reply: u8[>..] = [];
    binary::write_u32le(reply, res.status as u32);
    binary::write_u32le(reply, res.url.len as u32);
    binary::write_u32le(reply, res.headers.len as u32);
    binary::write_u32le(reply, res.body.len as u32);
    write_stdout(reply[..]);
    write_stdout(res.url[..]);
    write_stdout(res.headers[..]);
    write_stdout(res.body[..]);
    flush_stdout();
}

fn main() {
    var setting: u8[>..] = [];
    if arg_count() == 10 { arg(9, setting); }
    var lease = ddtcp::Lease { enabled: setting[..] == "keep", .. };
    var c = https::Client {};
    loop {
        var frame: u8[>..] = [];
        if !read_stdin(frame, 20) { break; }
        assert(frame.len == 20);
        transfer(frame[..], c, lease);
    }
    ddtcp::release(lease, c);
}
