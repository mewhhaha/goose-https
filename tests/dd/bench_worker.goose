// Same little-endian pipe format as transport.c. Inputs are the trusted
// benchmark controller's fixed DD request, after policy/JSON processing.
import std;
import os;
import binary;
import linux.fd;
import linux.tcp;
import worker_http;
import https;
import worker_tcp;
import fallback;

// Buffered stdin reader matching stock transport.c's stdio fread(4096) on socketpair,
// with transparent fallback to read_stdin when stdin is not a socket.
struct StdinBuf {
    buf: u8[4096] = [0; 4096],
    pos: i64 = 0,
    end: i64 = 0,
    sock: bool = true,
}

fn read_exact_in(sb: StdinBuf&, dst: u8[>..]&, n: i64) -> bool {
    if n == 0 { return true; }
    if !sb.sock { return ddhost::exact(dst, n); }
    var left = n;
    while left > 0 {
        if sb.pos < sb.end {
            let take = min(left, sb.end - sb.pos);
            dst.append(sb.buf[sb.pos..sb.pos + take]);
            sb.pos += take;
            left -= take;
            continue;
        }
        let got = linux::read(0, sb.buf[..]);
        if got == linux::INTR { continue; }
        if got == -88 {
            sb.sock = false;
            return ddhost::exact(dst, left);
        }
        if got <= 0 { return false; }
        sb.pos = 0;
        sb.end = got;
    }
    return true;
}

fn write_all_out(sb: StdinBuf&, data: const u8[:]) {
    if !sb.sock { write_stdout(data); return; }
    var off: i64 = 0;
    while off < data.len {
        let n = linux::write(1, data[off..]);
        if n == linux::INTR { continue; }
        if n == -88 {
            sb.sock = false;
            write_stdout(data[off..]);
            return;
        }
        assert(n > 0);
        off += n;
    }
}

fn size(frame: const u8[:], offset: i64, limit: i64) -> i64 {
    let n, ok = binary::read_u32le(frame, offset);
    assert(ok && n as i64 <= limit);
    return n as i64;
}

fn transfer(sb: StdinBuf&, frame: const u8[:], c: https::Client&, lease: ddtcp::Lease&,
            payload: u8[>..]&, reply: u8[>..]&, req: client::Request&, res: client::Response&) {
    req.timeout_ms = size(frame, 0, 30000);
    req.follow = false;
    req.cancel_slot = 0;
    req.valid = true;
    req.headers.clear();
    let m_len = size(frame, 4, 16);
    let u_len = size(frame, 8, 16384);
    let h_len = size(frame, 12, 65536);
    let b_len = size(frame, 16, 8388608);
    payload.clear();
    assert(read_exact_in(sb, payload, m_len + u_len + h_len + b_len));
    let method = payload[..m_len];
    let url = payload[m_len..m_len + u_len];
    req.headers.append(payload[m_len + u_len..m_len + u_len + h_len]);
    let body = payload[m_len + u_len + h_len..];
    assert(url == "https://fixture.test:8443/check?q=1");
    res.status = 0;
    res.decoded = false;
    res.url.clear();
    res.headers.clear();
    res.body.clear();
    res.error.clear();
    let ok = client::dispatch(req, method, url, body, res, c, lease);
    if !ok {
        write_stderr(res.error[..]);
        exit(1);
    }
    reply.clear();
    binary::write_u32le(reply, res.status as u32);
    binary::write_u32le(reply, res.url.len as u32);
    binary::write_u32le(reply, res.headers.len as u32);
    binary::write_u32le(reply, res.body.len as u32);
    reply.append(res.url[..]);
    reply.append(res.headers[..]);
    if res.body.len <= 4096 {
        reply.append(res.body[..]);
        write_all_out(sb, reply[..]);
    } else {
        write_all_out(sb, reply[..]);
        write_all_out(sb, res.body[..]);
    }
    if !sb.sock { flush_stdout(); }
}

fn main() {
    var setting: u8[>..] = [];
    if arg_count() == 10 { arg(9, setting); }
    var lease = ddtcp::Lease { enabled: setting[..] == "keep", .. };
    var c = https::Client {};
    var sb = StdinBuf {};
    var frame: u8[>..] = [];
    var payload: u8[>..] = [];
    var reply: u8[>..] = [];
    var req = client::Request {};
    var res = client::Response {};
    loop {
        frame.clear();
        if !read_exact_in(sb, frame, 20) { break; }
        assert(frame.len == 20);
        transfer(sb, frame[..], c, lease, payload, reply, req, res);
    }
    ddtcp::release(lease, c);
}
