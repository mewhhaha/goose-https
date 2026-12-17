// One exchange at a time. All lengths are in octets.
namespace http1;
import std;

let MAX_LINE: i64 = 8192;
let MAX_META: i64 = 65536;
let MAX_BODY: i64 = 8388608;
let MAX_STREAM: i64 = 1073741824;

fn lower(c: u8) -> u8 {
    if c >= 'A' && c <= 'Z' { return c + 32; }
    return c;
}

fn same(s: const u8[:], lowercase: const u8[:]) -> bool {
    if s.len != lowercase.len { return false; }
    for i in s.len { if lower(s[i]) != lowercase[i] { return false; } }
    return true;
}

fn digit(c: u8) -> bool { c >= '0' && c <= '9' }

fn hex(c: u8) -> i64 {
    if digit(c) { return c - '0'; }
    let b = lower(c);
    if b >= 'a' && b <= 'f' { return b - 'a' + 10; }
    return -1;
}

// DNS names only. Do not let an authority, port, or literal leak into SNI.
fn valid_host(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 253 { return false; }
    var n: i64 = 0;
    var alpha = false;
    for i in host.len {
        let c = lower(host[i]);
        if c == '.' {
            if n == 0 || host[i - 1] == '-' { return false; }
            n = 0;
            continue;
        }
        if c >= 'a' && c <= 'z' { alpha = true; }
        else if !digit(c) && (c != '-' || n == 0) { return false; }
        n += 1;
        if n > 63 { return false; }
    }
    return alpha && n > 0 && host[host.len - 1] != '-';
}

fn valid_target(s: const u8[:]) -> bool {
    if s.len == 0 || s[0] != '/' || s.len > MAX_LINE { return false; }
    for i in s.len {
        let c = s[i];
        if c == '%' {
            if i + 2 >= s.len || hex(s[i + 1]) < 0 || hex(s[i + 2]) < 0 { return false; }
        } else if c <= 32 || c >= 127 || c == '#' || c == '\\' { return false; }
    }
    return true;
}

fn valid_text(s: const u8[:]) -> bool {
    for c in s { if (c < 32 && c != '\t') || c == 127 { return false; } }
    return true;
}

fn field_colon(line: const u8[:]) -> i64 {
    for i in line.len {
        let c = line[i];
        if c == ':' {
            if i > 0 && valid_text(line[i + 1..]) { return i; }
            return -1;
        }
        if c <= 32 || c >= 127 { return -1; }
        for b in "()<>@,;:\\\"/[]?={}" { if c == b { return -1; } }
    }
    return -1;
}

fn reserved(name: const u8[:]) -> bool {
    return same(name, "host") || same(name, "connection") || same(name, "content-length") ||
        same(name, "transfer-encoding") || same(name, "expect") || same(name, "upgrade") ||
        same(name, "trailer") || same(name, "te") || same(name, "accept-encoding") ||
        same(name, "proxy-connection") || same(name, "proxy-authorization");
}

fn valid_fields(fields: const u8[:]) -> bool {
    if fields.len > MAX_META { return false; }
    var start: i64 = 0;
    for i in fields.len {
        if fields[i] != '\n' { continue; }
        if i <= start || fields[i - 1] != '\r' || i - start - 1 > MAX_LINE { return false; }
        let line = fields[start..i - 1];
        let k = field_colon(line);
        if k < 0 || reserved(line[..k]) { return false; }
        start = i + 1;
    }
    return start == fields.len;
}

// Append only after validating the entire request, including caller fields.
// The same host goes to TLS. The caller supplies an already escaped origin-form target.
fn encode(method: const u8[:], host: const u8[:], port: i64, target: const u8[:],
          fields: const u8[:], body: const u8[:], out: u8[>..]&,
          advertise_codings: bool = false, persistent: bool = false) -> bool {
    if body.len > MAX_BODY || !encode_head(method, host, port, target, fields, body.len, out, advertise_codings, persistent) { return false; }
    out.append(body);
    return true;
}

fn encode_head(method: const u8[:], host: const u8[:], port: i64, target: const u8[:],
               fields: const u8[:], size: i64, out: u8[>..]&,
               advertise_codings: bool = false, persistent: bool = false) -> bool {
    if method != "GET" && method != "HEAD" && method != "POST" { return false; }
    if !valid_host(host) || port < 1 || port > 65535 || !valid_target(target) ||
       !valid_fields(fields) || size < 0 || size > MAX_STREAM || (method != "POST" && size != 0) { return false; }
    out.append(method);
    out.push(' ');
    out.append(target);
    out.append(" HTTP/1.1\r\nHost: ");
    out.append(host);
    if port != 443 { out.push(':'); format_int(out, port); }
    if !persistent { out.append("\r\nConnection: close"); }
    out.append("\r\nAccept-Encoding: ");
    if advertise_codings { out.append("deflate, gzip, br, zstd"); }
    else { out.append("identity"); }
    out.append("\r\n");
    out.append(fields);
    if method == "POST" {
        out.append("Content-Length: ");
        format_int(out, size);
        out.append("\r\n");
    }
    out.append("\r\n");
    return true;
}

let STATUS: i64 = 0;
let FIELDS: i64 = 1;
let FIXED: i64 = 2;
let SIZE: i64 = 3;
let CHUNK: i64 = 4;
let CHUNK_END: i64 = 5;
let TRAILERS: i64 = 6;
let DONE: i64 = 7;
let FAILED: i64 = 8;

struct Decoder {
    status: i64 = 0,
    headers: u8[..65536] = [],
    head: bool = false,
    phase: i64 = STATUS,
    line: u8[..8192] = [],
    cr: bool = false,
    meta: i64 = 0,
    remaining: i64 = -1,
    chunked: bool = false,
    retire: bool = false,
    // Independent of the pending body buffer, which a streaming host drains.
    received: i64 = 0,
    limit: i64 = MAX_BODY,
    body: u8[>..] = [],
}

fn trim_ows(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t') { b -= 1; }
    return s[a..b];
}

fn length(s: const u8[:], base: i64, limit: i64) -> i64 {
    if s.len == 0 { return -1; }
    var n: i64 = 0;
    for c in s {
        let d = hex(c);
        if d < 0 || d >= base || d > limit || n > (limit - d) / base { return -1; }
        n = n * base + d;
    }
    return n;
}

fn finish_fields(d: Decoder&) -> bool {
    let code = d.status;
    if code < 200 || code == 204 {
        if code == 101 || d.remaining >= 0 || d.chunked { return false; }
        if code < 200 {
            d.retire = true;
            d.headers.clear();
            d.phase = STATUS;
        } else { d.phase = DONE; }
    } else if d.head || code == 304 || d.remaining == 0 { d.phase = DONE; }
    else if d.chunked { d.phase = SIZE; }
    else if d.remaining > 0 { d.phase = FIXED; }
    else { return false; } // No close-delimited bodies.
    return true;
}

fn parse_line(d: Decoder&, line: const u8[:]) -> bool {
    if d.phase == STATUS {
        if line.len < 13 || line[..9] != "HTTP/1.1 " || line[12] != ' ' || !valid_text(line[13..]) { return false; }
        let code = length(line[9..12], 10, 599);
        if code < 100 { return false; }
        d.status = code;
        d.phase = FIELDS;
    } else if d.phase == FIELDS {
        if line.len == 0 { return finish_fields(d); }
        let k = field_colon(line);
        if k < 0 { return false; }
        let name = line[..k];
        let value = trim_ows(line[k + 1..]);
        // Keep the reusable subset intentionally small. An explicit
        // connection option or transformation always ends this lease.
        if same(name, "connection") || same(name, "proxy-connection") ||
           same(name, "upgrade") || same(name, "content-encoding") { d.retire = true; }
        if same(name, "content-length") {
            if d.chunked || d.remaining >= 0 { return false; }
            d.remaining = length(value, 10, d.limit);
            if d.remaining < 0 { return false; }
        } else if same(name, "transfer-encoding") {
            if d.chunked || d.remaining >= 0 || !same(value, "chunked") { return false; }
            d.chunked = true;
        }
        d.headers.append(line);
        d.headers.append("\r\n");
    } else if d.phase == SIZE {
        d.remaining = length(line, 16, d.limit - d.received);
        if d.remaining < 0 { return false; }
        d.phase = if d.remaining == 0 { TRAILERS } else { CHUNK };
    } else {
        if line.len != 0 { return false; } // No trailers or extra data after chunk bytes.
        d.phase = if d.phase == TRAILERS { DONE } else { SIZE };
    }
    return true;
}

// Until DONE, streamed bytes are provisional. A short read, even at a line boundary,
// is never a signal of completion. The caller must fail incomplete EOF.
fn feed(d: Decoder&, data: const u8[:]) -> i64 {
    var unused: u8[>..] = [];
    return feed_capture(d,data,unused,false);
}

// This opt-in metadata sink shares the parser's total budget. It retains
// status lines and informational blocks, never body or chunk framing.
fn feed_capture(d: Decoder&, data: const u8[:], wire: u8[>..]&, capture: bool) -> i64 {
    var i: i64 = 0;
    while i < data.len {
        if d.phase == FAILED || d.phase == DONE { d.phase = FAILED; break; }
        if d.phase == FIXED || d.phase == CHUNK {
            let n = min(d.remaining, data.len - i);
            d.body.append(data[i..i + n]);
            i += n;
            d.remaining -= n;
            d.received += n;
            if d.remaining == 0 { d.phase = if d.phase == FIXED { DONE } else { CHUNK_END }; }
            continue;
        }
        let c = data[i];
        i += 1;
        d.meta += 1;
        if d.meta > MAX_META { d.phase = FAILED; break; }
        if capture && (d.phase == STATUS || d.phase == FIELDS) {
            if wire.len >= MAX_META { d.phase = FAILED; break; }
            wire.push(c);
        }
        if d.cr {
            d.cr = false;
            if c != '\n' || !parse_line(d, d.line[..]) { d.phase = FAILED; break; }
            d.line.clear();
        } else if c == '\r' { d.cr = true; }
        else if c == '\n' || d.line.len == MAX_LINE { d.phase = FAILED; break; }
        else { d.line.push(c); }
    }
    return d.phase;
}
