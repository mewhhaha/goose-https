// Trusted serial Linux driver. Each lease belongs to one host policy,
// route, realm and client. The default closes the socket after one job.
namespace ddtcp;
import std;
import os;
import https;
import publication;
import content;
import http1;
import codecs.decode;
import codecs.br.reader;
import codecs.zr.blocks;
import linux.fd;
import linux.tcp;
import linux.poll;
import linux.socket;

root struct Lease {
    enabled: bool = false,
    // Generation-wide, poll-only shutdown descriptor. The launcher owns
    // the writer. Per-slot cancellation can arrive later or independently.
    watch_fd: i64 = -1,
    fd: i64 = -1,
    route: i64 = 0,
    owner: publication::Owner = publication::Owner {},
    target: u8[>..] = [],
    rx_buf: u8[>..] = [],
    generation: i64 = 0,
    authorized_until: i64 = 0,
    observed: i64 = 0,
    prepared_mono: i64 = 0,
    cutoff: i64 = 0,
    uses: i64 = 0,
}

fn release(lease: Lease&, c: https::Client&) {
    var alert: u8[>..] = [];
    if !c.response.cleartext { https::retire(c, alert); }
    if lease.fd >= 0 {
        if alert.len > 0 { let _ = linux::write(lease.fd, alert[..]); }
        let _ = linux::close(lease.fd);
        lease.fd = -1;
    }
}

// A worker never lends its TLS state to another worker. An exact receipt
// for this lane's previous completed job is required even for the same realm.
fn assign(lease: Lease&, c: https::Client&, realm: i64, head: const publication::Head&,
          rules: const u8[:], acknowledged: bool) -> bool {
    if !acknowledged || realm != lease.owner.realm || !publication::same(lease.owner.head, head) ||
       lease.owner.rules[..] != rules { release(lease, c); }
    lease.owner = publication::Owner {};
    if realm <= 0 || head.epoch <= 0 || rules.len == 0 || rules.len > 4096 { return false; }
    lease.owner.realm = realm;
    lease.owner.head = head;
    lease.owner.rules.append(rules);
    return true;
}

fn within_window(lease: const Lease&, now: i64, ticks: i64, anchor_end: i64, peer_end: i64) -> bool {
    return (lease.owner.realm == 0 || publication::timely(lease.owner.head.sample, now)) &&
           now > 0 && now >= lease.observed && now <= anchor_end &&
           now <= peer_end && ticks < lease.cutoff;
}

fn prepare(lease: Lease&, c: https::Client&, host: const u8[:], port: i64, target: const u8[:], route: i64,
           generation: i64, until: i64, checked_at: i64 = 0) -> bool {
    let now = if checked_at > 0 { checked_at } else { time_ns() / 1000000000 };
    let ticks = clock_ns();
    if lease.fd >= 0 && lease.enabled && lease.uses < 64 &&
       generation == lease.generation && route == lease.route && c.port == port &&
       lease.target[..] == target && c.cfg.server_name[..] == host && https::can_reuse(c) &&
       within_window(lease, now, ticks, until, c.peer_deadline) &&
       linux::wait_one(lease.fd, linux::READ, 0) == 0 {
        lease.prepared_mono = ticks;
        return true;
    }
    release(lease, c);
    https::reset_retired(c);
    lease.uses = 0;
    lease.prepared_mono = 0;
    lease.target.clear();
    if target.len <= 8192 { lease.target.append(target); }
    lease.generation = generation;
    lease.authorized_until = until;
    lease.route = route;
    lease.observed = now;
    lease.cutoff = ticks + 10000000000;
    return false;
}

fn withdrawn(lease: const Lease&) -> bool {
    return lease.watch_fd != -1 && linux::wait_one(lease.watch_fd, linux::READ, 0) != 0;
}

fn await_io(fd: i64, event: i64, cancel: i64, watch_fd: i64, deadline: i64, error: u8[>..]&) -> bool {
    var tick = clock_ns();
    return await_io(fd, event, cancel, watch_fd, deadline, tick, error);
}

fn await_io(fd: i64, event: i64, cancel: i64, watch_fd: i64, deadline: i64, tick: i64&, error: u8[>..]&) -> bool {
    if watch_fd != -1 && !linux::valid_fd(watch_fd) {
        error.append("invalid shutdown descriptor");
        return false;
    }
    if !linux::valid_fd(fd) || !linux::valid_fd(cancel) ||
       (event & (linux::READ | linux::WRITE)) != event {
        error.append("poll failed");
        return false;
    }
    let has_watch = watch_fd != -1;
    let nbytes: i64 = if has_watch { 24 } else { 16 };
    var first = true;
    var recs: u8[24] = [
        (fd & 255) as! u8, ((fd >> 8) & 255) as! u8, ((fd >> 16) & 255) as! u8, ((fd >> 24) & 255) as! u8,
        (event & 255) as! u8, ((event >> 8) & 255) as! u8, 0, 0,
        (cancel & 255) as! u8, ((cancel >> 8) & 255) as! u8, ((cancel >> 16) & 255) as! u8, ((cancel >> 24) & 255) as! u8,
        1, 0, 0, 0,
        (watch_fd & 255) as! u8, ((watch_fd >> 8) & 255) as! u8, ((watch_fd >> 16) & 255) as! u8, ((watch_fd >> 24) & 255) as! u8,
        1, 0, 0, 0,
    ];
    loop {
        if first { first = false; } else { tick = clock_ns(); }
        let left = linux::remaining_ms(deadline, tick);
        if left == 0 { error.append("timeout"); return false; }
        recs[6] = 0; recs[7] = 0;
        recs[14] = 0; recs[15] = 0;
        if has_watch { recs[22] = 0; recs[23] = 0; }
        let count = linuxabi::socket(linuxabi::POLL, 0, left, recs[..nbytes]);
        if count == linux::INTR { continue; }
        if count < 0 { error.append("poll failed"); return false; }
        tick = clock_ns();
        if count == 0 || tick >= deadline { error.append("timeout"); return false; }
        if (has_watch && (recs[22] | recs[23]) != 0) || (recs[14] | recs[15]) != 0 {
            error.append("cancelled");
            return false;
        }
        if (recs[6] | recs[7]) != 0 { return true; }
    }
}

// Only a fresh, one-shot exchange on a host-selected socket may use HTTP.
// No TLS error, certificate policy or connection reuse path selects this mode.
fn start_cleartext(c: https::Client&, host: const u8[:], port: i64, method: const u8[:],
                   target: const u8[:], fields: const u8[:], body: const u8[:], out: u8[>..]&) -> bool {
    if c.state != https::NEW || out.len != 0 ||
       !http1::encode(method,host,port,target,fields,body,out,true,false,true) { return false; }
    c.response.cleartext = true;
    c.response.head = method == "HEAD";
    c.state = https::READING;
    return true;
}

// Flush pending bytes, including terminal alerts, and read at most once.
// Return (success, received). A terminal write or EOF has no new body.
fn advance(lease: Lease&, fd: i64, cancel: i64, deadline: i64, tick: i64&, c: https::Client&,
           out: u8[>..]&, error: u8[>..]&) -> bool, bool {
    loop {
        var sent: i64 = 0;
        while sent < out.len {
            if !await_io(fd, linux::WRITE, cancel, lease.watch_fd, deadline, tick, error) { return false, false; }
            // A slow handshake or partial send can cross the lease
            // boundary while waiting for readiness. Never write after expiry.
            if lease.enabled && c.state == https::READING &&
               !within_window(lease, time_ns() / 1000000000, tick,
                              lease.authorized_until, c.peer_deadline) {
                error.append("authorization expired");
                return false, false;
            }
            let n = linux::write(fd, out[sent..]);
            if n == linux::AGAIN || n == linux::INTR { tick = clock_ns(); continue; }
            if n <= 0 {
                // A peer may have closed before the final alert.
                if !https::active(c) { return true, false; }
                error.append("write failed");
                return false, false;
            }
            sent += n;
        }
        out.clear();
        if !https::active(c) { return true, false; }
        if !await_io(fd, linux::READ, cancel, lease.watch_fd, deadline, tick, error) { return false, false; }
        let n = linux::read(fd, lease.rx_buf[..]);
        if n == linux::AGAIN || n == linux::INTR { tick = clock_ns(); continue; }
        if c.response.cleartext {
            if n < 0 { error.append("HTTP read failed"); return false, false; }
            let phase = if n == 0 { http1::eof(c.response) } else { http1::feed(c.response,lease.rx_buf[..n]) };
            if phase == http1::FAILED { error.append("invalid or truncated HTTP response"); return false, false; }
            if phase == http1::DONE { c.state = https::COMPLETE; }
        } else {
            if n <= 0 { https::stop(c, false); return true, false; }
            https::feed(c, lease.rx_buf[..n], out);
        }
        return true, true;
    }
}

// One reader, scoped to this exchange. Drain the bytes that completed
// the headers before the next socket read. A failed drain is terminal.
fn receive<T>(reader: T&, lease: Lease&, body: coding::Content&, fd: i64, cancel: i64,
              deadline: i64, tick: i64&, c: https::Client&, out: u8[>..]&, error: u8[>..]&) -> bool {
    loop {
        if c.state >= 0 && !coding::consume(reader, body, c, cancel, deadline, error) {
            if error.len == 0 { error.append("invalid or excessive content encoding"); }
            coding::abort_reader(reader);
            return false;
        }
        let ok, received = advance(lease, fd, cancel, deadline, tick, c, out, error);
        if !ok { coding::abort_reader(reader); return false; }
        if !received { return true; }
    }
}

fn pump(lease: Lease&, reused: bool, body: coding::Content&, fd: i64, cancel: i64, deadline: i64,
        tick: i64&, c: https::Client&, out: u8[>..]&, error: u8[>..]&) -> bool {
    if !reused {
        if !await_io(fd, linux::WRITE, cancel, lease.watch_fd, deadline, tick, error) { return false; }
        if linux::socket_error(fd) != 0 { error.append("connect failed"); return false; }
    }
    let want_rx: i64 = if c.streaming { 18437 } else { 73728 };
    if lease.rx_buf.len != want_rx { lease.rx_buf.resize(want_rx, 0); }
    loop {
        let ok, received = advance(lease, fd, cancel, deadline, tick, c, out, error);
        if !received { return ok; }
        if c.state >= 0 && c.response.phase >= http1::FIXED { break; }
    }
    if !coding::select_coding(body, c) {
        error.append("invalid or excessive content encoding");
        return false;
    }
    if body.kind == coding::BROTLI {
        var br = brread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
        return receive(br, lease, body, fd, cancel, deadline, tick, c, out, error);
    }
    if body.kind == coding::ZSTD {
        var zs = zsread::Reader { wire_left: http1::MAX_BODY, room: http1::MAX_BODY, .. };
        return receive(zs, lease, body, fd, cancel, deadline, tick, c, out, error);
    }
    if body.kind != 0 {
        var df = codecs::decoder(body.kind, http1::MAX_BODY, http1::MAX_BODY);
        return receive(df, lease, body, fd, cancel, deadline, tick, c, out, error);
    }
    var plain = coding::Identity {};
    return receive(plain, lease, body, fd, cancel, deadline, tick, c, out, error);
}

fn exchange(lease: Lease&, body: coding::Content&, c: https::Client&, out: u8[>..]&, ip: const u8[:], port: i64,
            cancel: i64, budget: i64, error: u8[>..]&) -> bool {
    let now_mono = if lease.prepared_mono > 0 { let t = lease.prepared_mono; lease.prepared_mono = 0; t } else { clock_ns() };
    let deadline = now_mono + budget * 1000000;
    return exchange_until_at(lease, body, c, out, ip, port, cancel, deadline, now_mono, error);
}

fn exchange_until(lease: Lease&, body: coding::Content&, c: https::Client&, out: u8[>..]&, ip: const u8[:], port: i64,
                  cancel: i64, deadline: i64, error: u8[>..]&) -> bool {
    return exchange_until_at(lease, body, c, out, ip, port, cancel, deadline, clock_ns(), error);
}

fn exchange_until_at(lease: Lease&, body: coding::Content&, c: https::Client&, out: u8[>..]&, ip: const u8[:], port: i64,
                     cancel: i64, deadline: i64, now_mono: i64, error: u8[>..]&) -> bool {
    if c.response.cleartext && (lease.fd < 0 || lease.enabled || c.persistent || c.state != https::READING) {
        error.append("HTTP requires a dedicated socket");
        return false;
    }
    let reused = lease.fd >= 0;
    var tick = now_mono;
    // On a reused TLS socket with pending request bytes and time remaining,
    // pump -> advance -> await_io(WRITE) immediately polls fd, cancel, and watch_fd
    // and rejects watch_fd/cancel before writing. Pre-poll separately otherwise so
    // a pre-cancelled fresh request never opens a TCP socket and expired deadlines
    // preserve cancel-before-timeout error precedence.
    let defer_cancel_poll = reused && !c.response.cleartext && out.len > 0 && tick < deadline &&
                            (lease.watch_fd == -1 || linux::valid_fd(lease.watch_fd));
    if !defer_cancel_poll {
        // A queued task may have been cancelled before a worker picked it up.
        loop {
            let state = linux::wait_one(cancel, linux::READ, 0);
            if state == 0 { break; }
            if state == linux::INTR && clock_ns() < deadline { continue; }
            https::stop(c, true);
            if state < 0 { error.append("poll failed"); } else { error.append("cancelled"); }
            return false;
        }
        if withdrawn(lease) {
            https::stop(c, true);
            error.append("cancelled");
            return false;
        }
        if tick >= deadline {
            https::stop(c, true);
            error.append("timeout");
            return false;
        }
    }
    let fd = if reused { lease.fd } else { linux::start_connect(ip, port) };
    if fd < 0 { https::stop(c, false); error.append("connect failed"); return false; }
    let ok = pump(lease, reused, body, fd, cancel, deadline, tick, c, out, error);
    lease.fd = fd;
    lease.uses += 1;
    if !ok || !lease.enabled || !https::can_reuse(c) { release(lease, c); }
    else {
        let completed = time_ns() / 1000000000;
        if completed < lease.observed { release(lease, c); }
        else { lease.observed = completed; }
    }
    if !ok { body.plain.clear(); https::stop(c, true); }
    return ok;
}
