// Test host, with one already-connected loopback socket and a cancellation fd.
import std;
import os;
import worker_host;
import worker_tcp;
import content;
import https;

fn main() {
    var c = https::Client {};
    var out: u8[>..] = [];
    let fd = ddhost::option(1, 65535);
    let cancel = ddhost::option(2, 65535);
    assert(fd >= 3 && cancel >= 3);
    assert(ddtcp::start_cleartext(c, "[::1]", 8080, "GET", "/check", "", "", out));
    var result: u8[>..] = [];
    var body = coding::Content { plain: result, .. };
    var error: u8[>..] = [];
    var lease = ddtcp::Lease { enabled: true, fd: fd, .. };
    assert(!ddtcp::exchange(lease, body, c, out, "", 8080, cancel, 5000, error));
    assert(error[..] == "HTTP requires a dedicated socket" && lease.uses == 0);
    error.clear();
    lease.enabled = false;
    assert(ddtcp::exchange(lease, body, c, out, "", 8080, cancel, 5000, error));
    assert(lease.fd == -1 && lease.uses == 1 && error.len == 0);
    assert(c.state == https::COMPLETE && c.response.status == 200 && result[..] == "x\x00y");
    assert(!ddtcp::start_cleartext(c, "[::1]", 8080, "GET", "/check", "", "", out));
    print("ok single-use, routed IPv6 HTTP");
}
