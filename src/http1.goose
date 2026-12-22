// One exchange at a time. All lengths are in octets.
namespace http1;
import std;

let MAX_LINE: i64 = 8192;
let MAX_META: i64 = 65536;
let MAX_BODY: i64 = 8388608;
let MAX_STREAM: i64 = 1073741824;

inline fn lower(c: u8) -> u8 {
    if c >= 'A' && c <= 'Z' { return c + 32; }
    return c;
}

fn same(s: const u8[:], lowercase: const u8[:]) -> bool {
    if s.len != lowercase.len { return false; }
    for i in s.len { if lower(s[i]) != lowercase[i] { return false; } }
    return true;
}

inline fn digit(c: u8) -> bool { c >= '0' && c <= '9' }

inline fn hex(c: u8) -> i64 {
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

fn separator(text: const u8[:], c: u8, start: i64) -> i64 {
    for i in start..text.len { if text[i] == c { return i; } }
    return -1;
}

fn ipv4(text: const u8[:], dst: u8[:]) -> bool {
    if dst.len < 4 { return false; }
    var start: i64 = 0;
    for i in 4 {
        let end = if i == 3 { text.len } else { separator(text,'.',start) };
        if end <= start || end-start > 3 || (end-start > 1 && text[start] == '0') { return false; }
        let n = length(text[start..end],10,255);
        if n < 0 { return false; }
        dst[i] = n as u8;
        start = end+1;
    }
    return true;
}

// An unscoped IPv6 address has eight words, with at most one run of
// omitted zero words. The last two words can be written as dotted IPv4.
fn ipv6(text: const u8[:], dst: u8[:]) -> bool {
    if dst.len < 16 || text.len < 2 || text.len > 45 { return false; }
    var pos: i64 = 0;
    var used: i64 = 0;
    var gap: i64 = -1;
    if text[..2] == "::" { gap = 0; pos = 2; }
    while pos < text.len {
        var end = separator(text,':',pos);
        if end < 0 { end = text.len; }
        if end == pos || used >= 16 { return false; }
        if end == text.len && separator(text,'.',pos) >= 0 {
            if used > 12 || !ipv4(text[pos..],dst[used..used+4]) { return false; }
            used += 4;
            break;
        }
        if end-pos > 4 { return false; }
        let word = length(text[pos..end],16,65535);
        if word < 0 { return false; }
        dst[used] = (word >> 8) as u8;
        dst[used+1] = (word & 255) as u8;
        used += 2;
        if end == text.len { break; }
        pos = end+1;
        if pos == text.len { return false; }
        if text[pos] == ':' {
            if gap >= 0 { return false; }
            gap = used;
            pos += 1;
        }
    }
    if gap < 0 { return used == 16; }
    if used == 16 { return false; }
    for i in used-gap { dst[15-i] = dst[used-1-i]; }
    for i in gap..gap+16-used { dst[i] = 0; }
    return true;
}

// Brackets belong to the HTTP Host field, never to the socket address.
fn literal(host: const u8[:], dst: u8[:]) -> i64 {
    if host.len >= 4 && host[0] == '[' && host[host.len-1] == ']' {
        if ipv6(host[1..host.len-1],dst) { return 16; }
    } else if ipv4(host,dst) { return 4; }
    return 0;
}

fn request_host(host: const u8[:], cleartext: bool) -> bool {
    if valid_host(host) { return true; }
    var ip: u8[16] = [0;16];
    return cleartext && literal(host,ip) > 0;
}

fn authority_parts(value: const u8[:], cleartext: bool, require_port: bool) -> const u8[:], i64 {
    var start: i64 = 0;
    if cleartext && value.len > 0 && value[0] == '[' {
        start = separator(value,']',1)+1;
        if start == 0 { return "",0; }
    }
    let colon = separator(value,':',start);
    let host = value[..if colon < 0 { value.len } else { colon }];
    if !request_host(host,cleartext) { return "",0; }
    if colon < 0 {
        if require_port { return "",0; }
        return host, if cleartext { 80 } else { 443 };
    }
    let digits = value[colon+1..];
    if digits.len == 0 || digits[0] == '0' { return "",0; }
    let port = length(digits,10,65535);
    if port < 1 { return "",0; }
    return host,port;
}

// 0 = invalid, 1 = ordinary valid target char, 2 = '%' (must start %XX)
const TARGET_CHAR: u8[128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 0, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
];

fn valid_target(s: const u8[:]) -> bool {
    if s.len == 0 || s[0] != '/' || s.len > MAX_LINE { return false; }
    for i in s.len {
        let c = s[i];
        if c >= 128 { return false; }
        let k = TARGET_CHAR[c];
        if k == 1 { continue; }
        if k == 0 || i + 2 >= s.len || hex(s[i + 1]) < 0 || hex(s[i + 2]) < 0 { return false; }
    }
    return true;
}

const TCHAR: u8[128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0,
];

fn valid_text(s: const u8[:]) -> bool {
    for c in s {
        if c < 32 { if c != '\t' { return false; } }
        else if c == 127 { return false; }
    }
    return true;
}

fn field_colon(line: const u8[:]) -> i64 {
    for i in line.len {
        let c = line[i];
        if c == ':' {
            if i > 0 && valid_text(line[i + 1..]) { return i; }
            return -1;
        }
        if c >= 128 || TCHAR[c] == 0 { return -1; }
    }
    return -1;
}

fn reserved(name: const u8[:]) -> bool {
    let n = name.len;
    if n == 2 { return same(name, "te"); }
    if n == 4 { return same(name, "host"); }
    if n == 6 { return same(name, "expect"); }
    if n == 7 { return same(name, "upgrade") || same(name, "trailer"); }
    if n == 10 { return same(name, "connection") || same(name, "keep-alive"); }
    if n == 14 { return same(name, "content-length"); }
    if n == 15 { return same(name, "accept-encoding"); }
    if n == 16 { return same(name, "proxy-connection"); }
    if n == 17 { return same(name, "transfer-encoding"); }
    if n == 19 { return same(name, "proxy-authorization"); }
    return false;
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
          advertise_codings: bool = false, persistent: bool = false, cleartext: bool = false,
          trusted_host: bool = false, trusted_target: bool = false) -> bool {
    if body.len > MAX_BODY || !encode_head(method, host, port, target, fields, body.len, out, advertise_codings, persistent, cleartext, trusted_host, trusted_target) { return false; }
    out.append(body);
    return true;
}

fn encode_head(method: const u8[:], host: const u8[:], port: i64, target: const u8[:],
               fields: const u8[:], size: i64, out: u8[>..]&,
               advertise_codings: bool = false, persistent: bool = false, cleartext: bool = false,
               trusted_host: bool = false, trusted_target: bool = false) -> bool {
    let post = method == "POST";
    if !post && method != "GET" && method != "HEAD" { return false; }
    if (persistent && cleartext) || (!trusted_host && !request_host(host,cleartext)) || port < 1 || port > 65535 || (!trusted_target && !valid_target(target)) ||
       !valid_fields(fields) || size < 0 || size > MAX_STREAM || (!post && size != 0) { return false; }
    out.append(method);
    out.push(' ');
    out.append(target);
    out.append(" HTTP/1.1\r\nHost: ");
    out.append(host);
    let default_port = if cleartext { 80 } else { 443 };
    if port != default_port { out.push(':'); append_int(out, port); }
    if persistent {
        if advertise_codings { out.append("\r\nAccept-Encoding: deflate, gzip, br, zstd\r\n"); }
        else { out.append("\r\nAccept-Encoding: identity\r\n"); }
    } else {
        if advertise_codings { out.append("\r\nConnection: close\r\nAccept-Encoding: deflate, gzip, br, zstd\r\n"); }
        else { out.append("\r\nConnection: close\r\nAccept-Encoding: identity\r\n"); }
    }
    if fields.len > 0 { out.append(fields); }
    if post {
        out.append("Content-Length: ");
        append_int(out, size);
        out.append("\r\n\r\n");
    } else {
        out.append("\r\n");
    }
    return true;
}

fn append_int(out: u8[>..]&, n: i64) {
    if n < 10 { out.push(('0' + n) as! u8); return; }
    var buf: u8[20] = [0; 20];
    var i: i64 = 20;
    var v = n;
    while v > 0 {
        i -= 1;
        buf[i] = ('0' + (v % 10)) as! u8;
        v /= 10;
    }
    out.append(buf[i..]);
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
let UNTIL_EOF: i64 = 9;

struct Decoder {
    status: i64 = 0,
    headers: u8[..65536] = [],
    head: bool = false,
    cleartext: bool = false,
    http10: bool = false,
    phase: i64 = STATUS,
    line: u8[..8192] = [],
    cr: bool = false,
    meta: i64 = 0,
    remaining: i64 = -1,
    chunked: bool = false,
    retire: bool = false,
    encoded: bool = false,
    // Independent of the pending body buffer, which a streaming host drains.
    received: i64 = 0,
    limit: i64 = MAX_BODY,
    body: u8[>..] = [],
}

fn reset(d: Decoder&) {
    d.status = 0;
    d.headers.clear();
    d.head = false;
    d.cleartext = false;
    d.http10 = false;
    d.phase = STATUS;
    d.line.clear();
    d.cr = false;
    d.meta = 0;
    d.remaining = -1;
    d.chunked = false;
    d.retire = false;
    d.encoded = false;
    d.received = 0;
    d.limit = MAX_BODY;
    d.body.clear();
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
    if base == 10 && limit <= 100000000000000000 {
        for c in s {
            if c < '0' || c > '9' { return -1; }
            n = n * 10 + (c - '0') as i64;
            if n > limit { return -1; }
        }
        return n;
    }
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
            d.encoded = false;
            d.headers.clear();
            d.phase = STATUS;
        } else { d.phase = DONE; }
    } else if d.head || code == 304 || d.remaining == 0 { d.phase = DONE; }
    else if d.chunked { d.phase = SIZE; }
    else if d.remaining > 0 { d.phase = FIXED; }
    else if d.cleartext { d.phase = UNTIL_EOF; }
    else { return false; }
    return true;
}

fn parse_line(d: Decoder&, line: const u8[:], crlf: const u8[:] = "") -> bool {
    if d.phase == STATUS {
        if line.len < 13 { return false; }
        d.http10 = d.cleartext && line[..9] == "HTTP/1.0 ";
        if (!d.http10 && line[..9] != "HTTP/1.1 ") || line[12] != ' ' || !valid_text(line[13..]) { return false; }
        let code = if line[9] == '2' && line[10] == '0' && line[11] == '0' { 200 } else { length(line[9..12], 10, 599) };
        if code < 100 { return false; }
        d.status = code;
        d.phase = FIELDS;
    } else if d.phase == FIELDS {
        if line.len == 0 { return finish_fields(d); }
        let k = field_colon(line);
        if k < 0 { return false; }
        let name = line[..k];
        // Keep the reusable subset intentionally small. An explicit
        // connection option or transformation always ends this lease.
        let n = name.len;
        if n == 7 {
            if same(name, "upgrade") { d.retire = true; }
        } else if n == 10 {
            if same(name, "connection") { d.retire = true; }
        } else if n == 14 {
            if same(name, "content-length") {
                if d.chunked || d.remaining >= 0 { return false; }
                d.remaining = length(trim_ows(line[k + 1..]), 10, d.limit);
                if d.remaining < 0 { return false; }
            }
        } else if n == 16 {
            if same(name, "proxy-connection") { d.retire = true; }
            else if same(name, "content-encoding") { d.retire = true; d.encoded = true; }
        } else if n == 17 {
            if same(name, "transfer-encoding") {
                if d.http10 || d.chunked || d.remaining >= 0 || !same(trim_ows(line[k + 1..]), "chunked") { return false; }
                d.chunked = true;
            }
        }
        if crlf.len > 0 { d.headers.append(crlf); }
        else { d.headers.append(line); d.headers.append("\r\n"); }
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
    var unused: u8[>..] = [];
    return feed_into(d, data, wire, capture, unused, false);
}

// Same framing and bounds as feed_capture; when `direct` is true and no
// Content-Encoding header appeared, append identity body bytes directly into
// `sink` without buffering a duplicate copy in `d.body`.
fn feed_into(d: Decoder&, data: const u8[:], wire: u8[>..]&, capture: bool, sink: u8[>..]&, direct: bool) -> i64 {
    var i: i64 = 0;
    while i < data.len {
        if d.phase == FAILED || d.phase == DONE { d.phase = FAILED; break; }
        if d.phase == UNTIL_EOF {
            if data.len-i > d.limit-d.received { d.phase = FAILED; break; }
            if direct && !d.encoded { sink.append(data[i..]); } else { d.body.append(data[i..]); }
            d.received += data.len-i;
            break;
        }
        if d.phase == FIXED || d.phase == CHUNK {
            let n = min(d.remaining, data.len - i);
            if direct && !d.encoded { sink.append(data[i..i + n]); } else { d.body.append(data[i..i + n]); }
            i += n;
            d.remaining -= n;
            d.received += n;
            if d.remaining == 0 { d.phase = if d.phase == FIXED { DONE } else { CHUNK_END }; }
            continue;
        }
        if d.cr {
            let c = data[i];
            i += 1;
            d.meta += 1;
            if d.meta > MAX_META { d.phase = FAILED; break; }
            if capture && (d.phase == STATUS || d.phase == FIELDS) {
                if wire.len >= MAX_META { d.phase = FAILED; break; }
                wire.push(c);
            }
            d.cr = false;
            if c != '\n' || !parse_line(d, d.line[..]) { d.phase = FAILED; break; }
            d.line.clear();
            continue;
        }
        // Scan ahead to the next CR or LF while honoring MAX_META and MAX_LINE.
        let start = i;
        var cap = min(data.len - start, MAX_META - d.meta);
        let line_room = MAX_LINE - d.line.len;
        if cap > line_room + 1 { cap = line_room + 1; }
        let limit = start + cap;
        while i < limit {
            let b = data[i];
            if b <= '\r' && (b == '\r' || b == '\n') { break; }
            i += 1;
        }
        let span = i - start;
        if d.line.len == 0 && i + 1 < data.len && data[i] == '\r' && data[i + 1] == '\n' {
            if span > MAX_LINE || d.meta + span + 2 > MAX_META { d.phase = FAILED; break; }
            d.meta += span + 2;
            if capture && (d.phase == STATUS || d.phase == FIELDS) {
                if wire.len + span + 2 > MAX_META { d.phase = FAILED; break; }
                wire.append(data[start..i + 2]);
            }
            if !parse_line(d, data[start..i], data[start..i + 2]) { d.phase = FAILED; break; }
            i += 2;
            continue;
        }
        if span > 0 {
            if d.line.len + span > MAX_LINE { d.phase = FAILED; break; }
            d.meta += span;
            if capture && (d.phase == STATUS || d.phase == FIELDS) {
                if wire.len + span > MAX_META { d.phase = FAILED; break; }
                wire.append(data[start..i]);
            }
            d.line.append(data[start..i]);
        }
        if i >= data.len { break; }
        let c = data[i];
        i += 1;
        d.meta += 1;
        if d.meta > MAX_META { d.phase = FAILED; break; }
        if capture && (d.phase == STATUS || d.phase == FIELDS) {
            if wire.len >= MAX_META { d.phase = FAILED; break; }
            wire.push(c);
        }
        if c == '\r' { d.cr = true; }
        else if c == '\n' || d.line.len == MAX_LINE { d.phase = FAILED; break; }
        else { d.line.push(c); }
    }
    return d.phase;
}

// Called only on orderly socket EOF, never on a read error or timeout.
fn eof(d: Decoder&) -> i64 {
    if d.cleartext && d.phase == UNTIL_EOF { d.phase = DONE; }
    if d.phase != DONE { d.phase = FAILED; }
    return d.phase;
}
