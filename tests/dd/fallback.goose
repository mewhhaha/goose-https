// Harness-only bridge to DD's original libcurl transfer process.
// Framing is local little-endian u32. One reply per accepted request.
namespace ddhost;
import std;
import os;
import binary;
import worker_host;

var cached_mode: u8[>..] = [];
var cached_mode_ok: bool = false;

fn mode(out: u8[>..]&) {
    if !cached_mode_ok {
        arg(7, cached_mode);
        cached_mode_ok = true;
    }
    out.append(cached_mode[..]);
}

fn exact(dst: u8[>..]&, n: i64) -> bool {
    if n == 0 { return true; }
    return read_stdin(dst, n) && dst.len == n;
}

fn legacy(method: const u8[:], url: const u8[:], headers: const u8[:], body: const u8[:],
          timeout: i64, effective: u8[>..]&, head: u8[>..]&, data: u8[>..]&) -> i64 {
    var frame: u8[>..] = [];
    let budget = min(timeout, option(5, 30000));
    if budget <= 0 { return -1; }
    binary::write_u32le(frame, budget as u32);
    binary::write_u32le(frame, method.len as u32);
    binary::write_u32le(frame, url.len as u32);
    binary::write_u32le(frame, headers.len as u32);
    binary::write_u32le(frame, body.len as u32);
    write_stdout(frame[..]);
    write_stdout(method);
    write_stdout(url);
    write_stdout(headers);
    write_stdout(body);
    flush_stdout();
    var reply: u8[>..] = [];
    if !exact(reply, 16) { return -1; }
    let status, _ = binary::read_u32le(reply[..], 0);
    let u, _ = binary::read_u32le(reply[..], 4);
    let h, _ = binary::read_u32le(reply[..], 8);
    let b, _ = binary::read_u32le(reply[..], 12);
    if u > 65536 || h > 65536 || b > 8388608 ||
       !exact(effective, u as i64) || !exact(head, h as i64) || !exact(data, b as i64) { return -1; }
    return status as i64;
}
