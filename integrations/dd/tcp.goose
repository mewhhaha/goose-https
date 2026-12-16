// Trusted, single-transfer Linux driver. Host owns route, cancel descriptor
// and positive timeout in milliseconds. Driver owns only the new socket.
namespace ddtcp;
import std;
import os;
import https;
import content;
import http1;
import codecs.br.reader;
import codecs.zr.blocks;
import linux.fd;
import linux.tcp;
import linux.poll;

fn await_io(fd: i64, event: i64, cancel: i64, deadline: i64, error: u8[>..]&) -> bool {
    var set = linux::PollSet {};
    let sock = linux::watch(set, fd, event);
    let wake = linux::watch(set, cancel, linux::READ);
    loop {
        let left = linux::remaining_ms(deadline, clock_ns());
        if left == 0 { error.append("timeout"); return false; }
        let count = linux::wait(set, left);
        if count == linux::INTR { continue; }
        if count < 0 { error.append("poll failed"); return false; }
        if count == 0 || clock_ns() >= deadline { error.append("timeout"); return false; }
        if linux::ready(set, wake) != 0 { error.append("cancelled"); return false; }
        if linux::ready(set, sock) != 0 { return true; }
    }
}

fn pump(body: coding::Content&, br: brread::Reader&, zs: zsread::Reader&,
        fd: i64, cancel: i64, deadline: i64, c: https::Client&, out: u8[>..]&, error: u8[>..]&) -> bool {
    if !await_io(fd, linux::WRITE, cancel, deadline, error) { return false; }
    if linux::socket_error(fd) != 0 { error.append("connect failed"); return false; }
    var buf: u8[18437] = [0; 18437];
    loop {
        var sent: i64 = 0;
        while sent < out.len {
            if !await_io(fd, linux::WRITE, cancel, deadline, error) { return false; }
            let n = linux::write(fd, out[sent..]);
            if n == linux::AGAIN || n == linux::INTR { continue; }
            if n <= 0 {
                // A peer may have closed before the final alert.
                if !https::active(c) { return true; }
                error.append("write failed");
                return false;
            }
            sent += n;
        }
        out.clear();
        if !https::active(c) { return true; }
        if !await_io(fd, linux::READ, cancel, deadline, error) { return false; }
        let n = linux::read(fd, buf);
        if n == linux::AGAIN || n == linux::INTR { continue; }
        if n <= 0 { https::stop(c, false); return true; }
        https::feed(c, buf[..n], out);
        if c.state >= 0 && !coding::drain_content(body, br, zs, c, cancel, deadline, error) {
            if error.len == 0 { error.append("invalid or excessive content encoding"); }
            return false;
        }
    }
}

fn exchange(body: coding::Content&, c: https::Client&, out: u8[>..]&, ip: const u8[:], port: i64,
            cancel: i64, budget: i64, error: u8[>..]&) -> bool {
    let deadline = clock_ns() + budget * 1000000;
    // A queued task may have been cancelled before a worker picked it up.
    loop {
        let state = linux::wait_one(cancel, linux::READ, 0);
        if state == 0 { break; }
        if state == linux::INTR && clock_ns() < deadline { continue; }
        https::stop(c, true);
        if state < 0 { error.append("poll failed"); } else { error.append("cancelled"); }
        return false;
    }
    let fd = linux::start_connect(ip, port);
    if fd < 0 { https::stop(c, false); error.append("connect failed"); return false; }
    // Goose root readers live for exactly one exchange and cannot be nested.
    var br = brread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
    var zs = zsread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
    let ok = pump(body, br, zs, fd, cancel, deadline, c, out, error);
    let _ = linux::close(fd);
    if !ok { coding::abort_content(body, br, zs); https::stop(c, true); }
    return ok;
}
