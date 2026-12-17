// This opt-in host route runs only after DD restores and authorizes the
// public worker. The host fixes the realm, URL and ACL outside guest input.
import slots;
import sha256;
import pump;
import relay_queue;
import worker_host;
import publication;
import base64;
import linux.poll;

struct Relay {
    id: i64 = 0,
    conn: i64 = -1,
    handle: i64 = -1,
    deadline: i64 = 0,
    credit: i64 = -1,
    coded: bool = false,
    started: bool = false,
    stopped: bool = false,
}
var links: Relay[OUTBOUND_LIMIT] = [Relay {}; OUTBOUND_LIMIT];
var route_pin: u8[32] = [0; 32];
var stopping = false;
var parts_sent: i64 = 0;
var max_part: i64 = 0;
var full: i64 = 0;
var stopped: i64 = 0;
var finished: i64 = 0;
var blocked: i64 = 0;
var revoked_streams: i64 = 0;
var short_writes: i64 = 0;
var coded_frames: i64 = 0;
var coded_stopped: i64 = 0;

fn start_generation() -> bool {
    if arg_count() != 24 { return false; }
    var token: u8[>..] = [];
    var header: u8[>..] = [];
    arg(6,token);
    if !base64::decode(header,token[..]) || header.len != 72 { return false; }
    let sample, _ = binary::read_i64le(header[..],0);
    if !publication::timely(sample,time_ns()/1000000000) { return false; }
    policy_head.sample = sample;
    policy_head.epoch = ddhost::option(2,9223372036854775807);
    copy_from(policy_head.pin[..],header[8..40]);
    copy_from(route_pin[..],header[40..]);
    var bootstrap = https::Client {};
    var check = ddtcp::Lease { enabled:true, .. };
    if !ddtcp::assign(check,bootstrap,7,policy_head,"fixture.test:8443\n",false) ||
       !ddhost::trust("goose-managed",check) { return false; }
    return true;
}

fn relay_begin(conn: i64, req: const HttpRequest&, coded: bool) {
    if stopping || req.method[..] != "POST" || req.keep_alive ||
       req.body.len == 0 || req.body.len > 40960 ||
       g_pool.slots[g_pool.conns[conn].out_slot].len != 0 ||
       !publication::timely(policy_head.sample,time_ns()/1000000000) {
        send_error(conn,ERR_BAD_REQUEST,"relay unavailable",false,false);
        return;
    }
    var pay: u8[>..] = [];
    pay.append("{\"method\":\"POST\",\"url\":\"https://fixture.test:8443/check?q=1\",\"headers\":[[\"X-Test\",\"goose\"]],\"body_b64\":\"");
    base64::encode(pay, req.body[..]);
    pay.append("\"}");
    relay_coded = coded;
    relay_expiry = clock_ns()+g_srv.script_timeout_ms*1000000;
    let id = submit_transfer(7,"fixture.test:8443\n",pay[..]);
    if id == 0 {
        send_error(conn,ERR_OVERLOADED,"transfer queue full",false,false);
        return;
    }
    for active, slot in transfer_slots {
        if active.id == id {
            assert(links[slot].id == 0);
            links[slot] = Relay { id:id, conn:conn, handle:g_pool.conns[conn].handle,
                deadline:relay_expiry, coded:coded, .. };
            g_pool.conns[conn].fetch_pending = true;
            js_slots[7].instance = 7;
            js_slots[7].pins += 1;
            js_slots[7].transfers += 1;
            full = max(full,transfer_count);
            return;
        }
    }
    assert(false);
}

fn live_link(link: const Relay&) -> bool {
    return link.conn >= 0 && g_pool.conns[link.conn].active &&
           g_pool.conns[link.conn].handle == link.handle;
}

fn revoke(slot: i64) {
    let link = links[slot];
    if link.stopped { return; }
    links[slot].stopped = true;
    stopped += 1;
    if link.coded { coded_stopped += 1; }
    cancel_transfer(7,link.id);
    if live_link(link) { pool_close_conn(g_pool,link.conn); }
}

fn check_links() {
    for link, slot in links {
        if link.id == 0 { continue; }
        if stopping || clock_ns() >= link.deadline || !live_link(link) { revoke(slot); }
        if link.credit >= 0 {
            if live_link(link) {
                pool_flush_write(g_pool,link.conn);
                if !live_link(link) { revoke(slot); }
                else if g_pool.slots[g_pool.conns[link.conn].out_slot].len > 0 { continue; }
            }
            links[slot].credit = -1;
            resolve_lease(link.credit,link.id,true);
        }
    }
}

fn relay_watch(poll: tcp::PollSet&, delay: i64) -> i64 {
    var left = delay;
    for link in links {
        if link.id == 0 || link.stopped { continue; }
        tcp::watch(poll,link.handle,link.credit >= 0);
        left = min(left,linux::remaining_ms(link.deadline,clock_ns()));
    }
    return left;
}

fn relay_ready(h: i64, flags: i64) -> bool {
    for link, slot in links {
        if link.id == 0 || link.handle != h { continue; }
        // This narrow endpoint requires a single close-delimited client
        // session. Do not accept a pipelined request while it owns a slot.
        if (flags & (tcp::READ | tcp::CLOSED)) != 0 { revoke(slot); }
        return true;
    }
    return false;
}

fn relay_pump() {
    if !stopping && linux::wait_one(0,linux::READ,0) != 0 { begin_drain(); }
    check_links();
    for _ in 4 {
        let part, ok = qpoll<RelayPart>();
        if !ok { break; }
        let link = links[part.slot];
        assert(part.serial == link.id && link.credit < 0 && part.data.len > 0 && part.data.len <= 49152);
        links[part.slot].credit = part.lane;
        if clock_ns() >= link.deadline || stopping { revoke(part.slot); }
        if !links[part.slot].stopped && live_link(link) {
            var frame: u8[>..] = [];
            if !link.started {
                http_write_chunked_head(200,"content-type: application/octet-stream\n",false,frame);
                links[part.slot].started = true;
            }
            http_write_chunk(part.data[..],frame);
            assert(frame.len <= 65536);
            parts_sent += 1;
            max_part = max(max_part,frame.len);
            pool_send_response(g_pool,link.conn,frame[..]);
            if link.coded { coded_frames += 1; }
            if live_link(link) {
                let pending = g_pool.slots[g_pool.conns[link.conn].out_slot].len;
                if pending > 0 { blocked += 1; }
                if link.coded && pending > 0 && pending < frame.len { short_writes += 1; }
            }
        }
    }
    check_links();
    while transfer_count > 0 {
        var meta: u8[>..] = [];
        if !pump_one(meta) { break; }
        let index, _ = binary::read_u32le(meta[..],8);
        let slot = index as i64;
        let link = links[slot];
        assert(link.id > 0 && link.credit == -1 && delivery_id == 0);
        // finish_transfer already released the slot. Recheck at commit
        // without signalling a cancellation to the next owner.
        if live_link(link) && (clock_ns() >= link.deadline ||
           linux::wait_one(0,linux::READ,0) != 0) { pool_close_conn(g_pool,link.conn); }
        if live_link(link) {
            let cidx = link.conn;
            g_pool.conns[cidx].fetch_pending = false;
            g_pool.conns[cidx].close_after_write = true;
            if delivery.len >= 13 && delivery[4..13] == "{\"status\"" {
                var end: u8[>..] = [];
                if !link.started { http_write_chunked_head(200,"",false,end); }
                http_write_chunk_end(end);
                pool_send_response(g_pool,cidx,end[..]);
            } else if link.started { pool_close_conn(g_pool,cidx); }
            else { send_error(cidx,ERR_RUNTIME,"upstream failed",false,false); }
        }
        finished += 1;
        links[slot] = Relay {};
        delivery.clear();
    }
}

fn begin_drain() {
    if stopping { return; }
    stopping = true;
    tcp::close(g_srv.public_listener);
    g_fetch.buffered.clear();
    check_links();
    // Revoke the public side immediately, including pending writers.
    // Let DD's own completion and codec pumps release the jobs. A late
    // result cannot flush to a closed handle or acquire a new client.
    for job in g_fetch.jobs {
        if job.state != FETCH_FREE && job.stream_handle >= 0 &&
           g_pool.conns[job.conn].handle == job.stream_handle &&
           !executor::expired(job.deadline) { revoked_streams += 1; }
    }
    for c, idx in g_pool.conns {
        if c.active { pool_close_conn(g_pool,idx); }
    }
    // Control loss can also arrive after this turn's fetch pump.
    // Do not poll invalidated handles or defer their cancellation.
    wake_fetches();
}
