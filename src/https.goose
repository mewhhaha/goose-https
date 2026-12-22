// Serial TLS 1.3 exchanges. The caller owns transport, deadlines and
// cancellation. Consume every output batch in order before feeding more.
namespace https;
import std;
import http1;
import handshake;
import pool;
import asn1;
import x509;
import os;
import tls;

let NEW: i64 = 0;
let HANDSHAKE: i64 = 1;
let READING: i64 = 2;
let COMPLETE: i64 = 3;
let UPLOADING: i64 = 4;
let MAX_BATCH: i64 = 65536;
let MAX_WRITE: i64 = 16384;
let BAD_REQUEST: i64 = -1;
let BAD_ROOTS: i64 = -2;
let TLS_ERROR: i64 = -3;
let BAD_RESPONSE: i64 = -4;
let TRUNCATED: i64 = -5;
let CANCELLED: i64 = -6;
let STREAM_ERROR: i64 = -7;

root struct Client {
    state: i64 = NEW,
    streaming: bool = false,
    persistent: bool = false,
    peer_deadline: i64 = 0,
    port: i64 = 0,
    roots_gen: i64 = 0,
    upload_left: i64 = 0,
    response: http1::Decoder = http1::Decoder {},
    capture_head: bool = false,
    wire_head: u8[>..] = [],
    pending: u8[>..] = [],
    app_buf: u8[>..] = [],
    cfg: tls::ClientConfig = tls::client_config("", ""),
    conn: tls::Conn = tls::new_conn(false, 0),
}

fn finish(c: Client&, state: i64, out: u8[>..]&) -> i64 {
    c.pending.clear();
    c.app_buf.clear();
    if state < 0 { c.response.body.clear(); }
    tls::close(c.conn, out);
    if !c.conn.wiped { tls::wipe(c.conn); }
    c.state = state;
    return state;
}

fn start(c: Client&, host: const u8[:], port: i64, roots_der: const u8[:],
         method: const u8[:], target: const u8[:], fields: const u8[:], body: const u8[:],
         out: u8[>..]&, advertise_codings: bool = false) -> i64 {
    if c.state != NEW { return c.state; }
    if !http1::encode(method, host, port, target, fields, body, c.pending, advertise_codings) {
        return finish(c, BAD_REQUEST, out);
    }
    return begin(c, host, roots_der, method, out);
}

// Stream a fixed-length upload and/or drain a response incrementally.
// Both limits are explicit. A server may send a final response mid-upload.
fn start_stream(c: Client&, host: const u8[:], port: i64, roots_der: const u8[:],
                method: const u8[:], target: const u8[:], fields: const u8[:],
                upload_size: i64, response_limit: i64, out: u8[>..]&) -> i64 {
    if c.state != NEW { return c.state; }
    if response_limit < 0 || response_limit > http1::MAX_STREAM ||
       !http1::encode_head(method, host, port, target, fields, upload_size, c.pending) {
        return finish(c, BAD_REQUEST, out);
    }
    c.streaming = true;
    c.upload_left = upload_size;
    c.response.limit = response_limit;
    return begin(c, host, roots_der, method, out);
}

fn begin(c: Client&, host: const u8[:], roots_der: const u8[:], method: const u8[:],
         out: u8[>..]&) -> i64 {
    let roots, ok = x509::pool_of(roots_der);
    if !ok { return finish(c, BAD_ROOTS, out); }
    return begin_pool(c, host, roots, method, out);
}

// The caller supplies a validated trust pool. TLS takes a private copy
// and still verifies the peer and path on every handshake.
fn start_pool(c: Client&, host: const u8[:], port: i64, roots: const x509::CertPool&,
              method: const u8[:], target: const u8[:], fields: const u8[:], body: const u8[:],
              out: u8[>..]&, advertise_codings: bool = false, persistent: bool = false,
              roots_gen: i64 = 0, trusted_target: bool = false) -> i64 {
    if c.state != NEW { return c.state; }
    if !http1::encode(method, host, port, target, fields, body, c.pending, advertise_codings, persistent, false, false, trusted_target) {
        return finish(c, BAD_REQUEST, out);
    }
    c.port = port;
    c.persistent = persistent;
    return begin_pool(c, host, roots, method, out, roots_gen);
}

// The host must independently check the route, owner, trust generation,
// elapsed time, egress policy and socket quiescence before another request.
fn can_reuse(c: const Client&) -> bool {
    if !c.persistent || c.streaming || c.state != COMPLETE || c.response.retire ||
       c.response.head || c.response.chunked || c.response.status != 200 ||
       !tls::connected(c.conn) || !tls::peer_verified(c.conn) || c.conn.wiped ||
       c.conn.inbuf.len != 0 || c.conn.hs.len != 0 { return false; }
    return c.peer_deadline > 0;
}

// Called once after successful verification. The peer may supply certificates
// outside the selected path. Bound all of them conservatively and leave the
// verifier's chain choice and signature checks untouched.
fn chain_deadline(c: const Client&) -> i64 {
    let chain = c.conn.chain[..];
    let leaf, valid = asn1::read(chain, 0, chain.len);
    if !valid || !tls::peer_verified(c.conn) { return 0; }
    var deadline = c.conn.peer_not_after;
    let now = time_ns() / 1000000000;
    var pos = leaf.end;
    while pos < chain.len {
        let tag, ok = asn1::read(chain, pos, chain.len);
        if !ok || tag.end <= pos { return 0; }
        let issuer, rc = x509::parse(chain[pos..tag.end]);
        if rc != x509::OK || now < issuer.not_before { return 0; }
        deadline = min(deadline, issuer.not_after);
        pos = tag.end;
    }
    if now <= 0 || now > deadline { return 0; }
    return deadline;
}

// Retire an idle connection or abandon an incomplete one. Only complete
// requests may emit a best-effort closing alert. Never flush queued data.
fn retire(c: Client&, alert: u8[>..]&) {
    if c.state == COMPLETE { tls::close(c.conn, alert); }
    if c.state != NEW && !c.conn.wiped { tls::wipe(c.conn); }
    c.persistent = false;
    c.peer_deadline = 0;
}

fn reset_retired(c: Client&) {
    if c.state == NEW { return; }
    assert(c.conn.wiped && !c.streaming);
    tls::reset_client_conn(c.conn, 0);
    c.wire_head.clear();
    http1::reset(c.response);
    c.pending.clear();
    c.app_buf.clear();
    c.state = NEW;
}

fn again(c: Client&, host: const u8[:], port: i64, method: const u8[:], target: const u8[:],
         fields: const u8[:], body: const u8[:], out: u8[>..]&, trusted_target: bool = false) -> i64 {
    if !can_reuse(c) || c.cfg.server_name[..] != host || port != c.port ||
       !http1::encode(method, host, port, target, fields, body, c.pending, false, true, false, true, trusted_target) {
        return finish(c, BAD_REQUEST, out);
    }
    c.wire_head.clear();
    http1::reset(c.response);
    c.response.head = method == "HEAD";
    if !tls::send(c.conn, c.pending[..], out) { return finish(c, TLS_ERROR, out); }
    c.pending.clear();
    c.state = READING;
    return c.state;
}

fn begin_pool(c: Client&, host: const u8[:], roots: const x509::CertPool&, method: const u8[:],
              out: u8[>..]&, roots_gen: i64 = 0) -> i64 {
    if x509::pool_len(roots) == 0 { return finish(c, BAD_ROOTS, out); }
    let need_copy = roots_gen <= 0 || roots_gen != c.roots_gen || x509::pool_len(c.cfg.roots) == 0;
    tls::client_config_reuse(c.cfg, host, roots, need_copy);
    if need_copy { c.roots_gen = if roots_gen > 0 { roots_gen } else { 0 }; }
    tls::add_alpn(c.cfg.alpn, "http/1.1");
    c.response.head = method == "HEAD";
    tls::client_start(c.conn, c.cfg, out);
    if tls::failed(c.conn) { return finish(c, TLS_ERROR, out); }
    c.state = HANDSHAKE;
    return c.state;
}

fn active(c: const Client&) -> bool {
    return c.state == HANDSHAKE || c.state == READING || c.state == UPLOADING;
}

// Flush each output batch before writing more. An early final status ends
// the upload. A producer must stop when the state leaves UPLOADING.
fn write(c: Client&, data: const u8[:], out: u8[>..]&) -> i64 {
    if c.state != UPLOADING { return c.state; }
    if data.len == 0 || data.len > MAX_WRITE || data.len > c.upload_left {
        return finish(c, STREAM_ERROR, out);
    }
    if !tls::send(c.conn, data, out) { return finish(c, TLS_ERROR, out); }
    c.upload_left -= data.len;
    if c.upload_left == 0 { c.state = READING; }
    return c.state;
}

// The caller may pause with a borrowed body slice until its sink is ready.
fn consume(c: Client&) {
    if c.streaming { c.response.body.clear(); }
}

fn feed(c: Client&, input: const u8[:], out: u8[>..]&) -> i64 {
    var unused: u8[>..] = [];
    return feed_into(c, input, out, unused, false);
}

fn feed_into(c: Client&, input: const u8[:], out: u8[>..]&, sink: u8[>..]&, direct: bool) -> i64 {
    if !active(c) { return c.state; }
    if c.streaming && (input.len > MAX_BATCH || c.response.body.len > 0) {
        return finish(c, STREAM_ERROR, out);
    }
    c.app_buf.clear();
    if tls::client_feed(c.conn, c.cfg, input, out, c.app_buf) != 0 { return finish(c, TLS_ERROR, out); }
    if c.state == HANDSHAKE {
        if c.app_buf.len != 0 { return finish(c, BAD_RESPONSE, out); }
        if tls::connected(c.conn) {
            if !tls::peer_verified(c.conn) || (c.conn.alpn.len > 0 && c.conn.alpn[..] != "http/1.1") ||
               !tls::send(c.conn, c.pending[..], out) { return finish(c, TLS_ERROR, out); }
            if c.persistent { c.peer_deadline = chain_deadline(c); }
            c.pending.clear();
            c.state = if c.upload_left > 0 { UPLOADING } else { READING };
        }
    } else {
        let phase = http1::feed_into(c.response, c.app_buf[..], c.wire_head, c.capture_head, sink, direct && !c.streaming);
        if c.state == UPLOADING && c.response.status >= 200 { c.state = READING; }
        if phase == http1::FAILED { return finish(c, BAD_RESPONSE, out); }
        if phase == http1::DONE {
            c.state = COMPLETE;
            if can_reuse(c) { return COMPLETE; }
            return finish(c, COMPLETE, out);
        }
    }
    if tls::closed(c.conn) { return finish(c, TRUNCATED, out); }
    return c.state;
}

// The socket has gone away or the host has cancelled the operation.
fn stop(c: Client&, cancelled: bool) -> i64 {
    if !active(c) { return c.state; }
    var discard: u8[>..] = [];
    return finish(c, if cancelled { CANCELLED } else { TRUNCATED }, discard);
}
