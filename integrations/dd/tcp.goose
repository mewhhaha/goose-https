// Trusted serial Linux driver. Each lease belongs to one host policy,
// route, realm and client. The default closes the socket after one job.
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

struct Lease {
    enabled: bool = false,
    fd: i64 = -1,
    route: i64 = 0,
    generation: i64 = 0,
    observed: i64 = 0,
    cutoff: i64 = 0,
    uses: i64 = 0,
}

fn release(lease: Lease&, c: https::Client&) {
    var alert: u8[>..] = [];
    https::retire(c, alert);
    if lease.fd >= 0 {
        if alert.len > 0 { let _ = linux::write(lease.fd, alert[..]); }
        let _ = linux::close(lease.fd);
        lease.fd = -1;
    }
}

fn within_window(lease: const Lease&, now: i64, ticks: i64, anchor_end: i64, peer_end: i64) -> bool {
    return now > 0 && now >= lease.observed && now <= anchor_end &&
           now <= peer_end && ticks < lease.cutoff;
}

fn prepare(lease: Lease&, c: https::Client&, host: const u8[:], port: i64, route: i64,
           generation: i64, until: i64) -> bool {
    let now = time_ns() / 1000000000;
    if lease.fd >= 0 && lease.enabled && lease.uses < 64 &&
       generation == lease.generation && route == lease.route && c.port == port &&
       c.cfg.server_name[..] == host && https::can_reuse(c) &&
       within_window(lease, now, clock_ns(), until, c.conn.peer_not_after) &&
       linux::wait_one(lease.fd, linux::READ, 0) == 0 { return true; }
    release(lease, c);
    https::reset_retired(c);
    lease.uses = 0;
    lease.generation = generation;
    lease.route = route;
    lease.observed = now;
    lease.cutoff = clock_ns() + 10000000000;
    return false;
}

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

fn exchange(lease: Lease&, body: coding::Content&, c: https::Client&, out: u8[>..]&, ip: const u8[:], port: i64,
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
    let fd = if lease.fd >= 0 { lease.fd } else { linux::start_connect(ip, port) };
    if fd < 0 { https::stop(c, false); error.append("connect failed"); return false; }
    // Goose root readers live for exactly one exchange and cannot be nested.
    var br = brread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
    var zs = zsread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
    let ok = pump(body, br, zs, fd, cancel, deadline, c, out, error);
    lease.fd = fd;
    lease.uses += 1;
    if !ok || !lease.enabled || !https::can_reuse(c) { release(lease, c); }
    else {
        let completed = time_ns() / 1000000000;
        if completed < lease.observed { release(lease, c); }
        else { lease.observed = completed; }
    }
    if !ok { coding::abort_content(body, br, zs); https::stop(c, true); }
    return ok;
}
