// A single TLS 1.3 exchange. The caller owns transport, deadlines and
// cancellation. Consume every output batch in order before feeding more.
namespace https;
import std;
import http1;
import handshake;
import pool;
import tls;

let NEW: i64 = 0;
let HANDSHAKE: i64 = 1;
let READING: i64 = 2;
let COMPLETE: i64 = 3;
let BAD_REQUEST: i64 = -1;
let BAD_ROOTS: i64 = -2;
let TLS_ERROR: i64 = -3;
let BAD_RESPONSE: i64 = -4;
let TRUNCATED: i64 = -5;
let CANCELLED: i64 = -6;

root struct Client {
    state: i64 = NEW,
    response: http1::Decoder = http1::Decoder {},
    pending: u8[>..] = [],
    cfg: tls::ClientConfig = tls::client_config("", ""),
    conn: tls::Conn = tls::new_conn(false, 0),
}

fn finish(c: Client&, state: i64, out: u8[>..]&) -> i64 {
    c.pending.clear();
    tls::close(c.conn, out);
    if !c.conn.wiped { tls::wipe(c.conn); }
    c.state = state;
    return state;
}

fn start(c: Client&, host: const u8[:], port: i64, roots_der: const u8[:],
         method: const u8[:], target: const u8[:], fields: const u8[:], body: const u8[:],
         out: u8[>..]&) -> i64 {
    if c.state != NEW { return c.state; }
    if !http1::encode(method, host, port, target, fields, body, c.pending) {
        return finish(c, BAD_REQUEST, out);
    }
    let roots, ok = x509::pool_of(roots_der);
    if !ok || x509::pool_len(roots) == 0 { return finish(c, BAD_ROOTS, out); }
    c.cfg = tls::client_config_pool(host, roots);
    c.cfg.min_version = tls::VERSION_TLS13;
    tls::add_alpn(c.cfg.alpn, "http/1.1");
    c.response.head = method == "HEAD";
    tls::client_start(c.conn, c.cfg, out);
    if tls::failed(c.conn) { return finish(c, TLS_ERROR, out); }
    c.state = HANDSHAKE;
    return c.state;
}

fn active(c: const Client&) -> bool { c.state == HANDSHAKE || c.state == READING }

fn feed(c: Client&, input: const u8[:], out: u8[>..]&) -> i64 {
    if !active(c) { return c.state; }
    var app: u8[>..] = [];
    if tls::client_feed(c.conn, c.cfg, input, out, app) != 0 { return finish(c, TLS_ERROR, out); }
    if c.state == HANDSHAKE {
        if app.len != 0 { return finish(c, BAD_RESPONSE, out); }
        if tls::connected(c.conn) {
            if !tls::peer_verified(c.conn) || (c.conn.alpn.len > 0 && c.conn.alpn[..] != "http/1.1") ||
               !tls::send(c.conn, c.pending[..], out) { return finish(c, TLS_ERROR, out); }
            c.pending.clear();
            c.state = READING;
        }
    } else {
        let phase = http1::feed(c.response, app[..]);
        if phase == http1::FAILED { return finish(c, BAD_RESPONSE, out); }
        if phase == http1::DONE { return finish(c, COMPLETE, out); }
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
