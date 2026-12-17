namespace coding;
import std;
import os;
import linux.fd;
import linux.poll;
import http1;
import https;
import codecs.stream;
import codecs.decode;
import codecs.br.reader;
import codecs.br_decode;
import codecs.zr.blocks;
import codecs.zs_read;

const BROTLI: i64 = 1;
const ZSTD: i64 = 2;

// A streaming owner can yield between decoder calls without discarding
// unconsumed wire input. The total survives every acknowledgement.
struct Progress {
    offset: i64 = 0,
    total: i64 = 0,
    more: bool = false,
}

// DD JSON stays private until checksum and EOF. A streaming host must
// consume each provisional part and resume while progress.more is set.
root struct Content {
    progress: Progress = Progress {},
    selected: bool = false,
    kind: i64 = 0,
    decoder: codecs::Decoder = codecs::decoder(codecs::GZIP, http1::MAX_BODY, http1::MAX_BODY),
    plain: u8[>..]&,
}

fn abort_content(state: Content&, br: brread::Reader&, zs: zsread::Reader&) {
    if state.kind == BROTLI { codecs::cancel(br); }
    else if state.kind == ZSTD { codecs::cancel(zs); }
    else if state.kind != 0 { codecs::cancel(state.decoder); }
    state.plain.clear();
}

fn drain_content(state: Content&, br: brread::Reader&, zs: zsread::Reader&, c: https::Client&, cancel: i64, deadline: i64, error: u8[>..]&) -> bool {
    if c.response.phase < http1::FIXED || c.response.head ||
       c.response.status == 204 || c.response.status == 304 { return true; }
    if !state.selected {
        var pos: i64 = 0;
        var seen = false;
        let h = c.response.headers[..];
        while pos < h.len {
            let end = find_byte(h, '\n', pos);
            if end <= pos { return false; }
            let line = h[pos..end-1];
            pos = end + 1;
            let colon = find_byte(line, ':', 0);
            if colon <= 0 { return false; }
            if !http1::same(line[..colon], "content-encoding") { continue; }
            let v = http1::trim_ows(line[colon+1..]);
            if seen { return false; }
            seen = true;
            if http1::same(v, "identity") { continue; }
            if http1::same(v, "deflate") {
                state.kind = codecs::ZLIB;
                state.decoder = codecs::decoder(codecs::ZLIB, http1::MAX_BODY, http1::MAX_BODY);
            } else if http1::same(v, "gzip") { state.kind = codecs::GZIP; }
            else if http1::same(v, "br") { state.kind = BROTLI; }
            else if http1::same(v, "zstd") { state.kind = ZSTD; }
            else { return false; }
        }
        state.selected = true;
    }
    if state.kind == 0 {
        // Streaming consumes parser chunks on credit. Atomic replies
        // accumulate in DD, while the parser keeps its own byte total.
        if !c.streaming {
            state.plain.append(c.response.body[..]);
            c.response.body.clear();
        }
        return true;
    }
    if state.kind == BROTLI { return drain(br, state.plain, state.progress, c, cancel, deadline, error); }
    if state.kind == ZSTD { return drain(zs, state.plain, state.progress, c, cancel, deadline, error); }
    return drain(state.decoder, state.plain, state.progress, c, cancel, deadline, error);
}

fn active(cancel: i64, deadline: i64, error: u8[>..]&) -> bool {
    loop {
        if clock_ns() >= deadline {
            error.append("timeout");
            return false;
        }
        let signal = linux::wait_one(cancel, linux::READ, 0);
        if signal == linux::INTR { continue; }
        if signal != 0 {
            if signal < 0 { error.append("poll failed"); } else { error.append("cancelled"); }
            return false;
        }
        return true;
    }
}

fn drain<T>(reader: T&, plain: u8[>..]&, progress: Progress&, c: https::Client&, cancel: i64, deadline: i64, error: u8[>..]&) -> bool {
    var scratch: u8[4096] = [0; 4096];
    // Never let an unacknowledged part accumulate across calls.
    if c.streaming && plain.len != 0 { return false; }
    var at = progress.offset;
    progress.more = false;
    loop {
        if !active(cancel, deadline, error) { return false; }
        let used, made, rc = codecs::decode(reader, c.response.body[at..], scratch);
        if rc < 0 || made > http1::MAX_BODY - progress.total || (rc == codecs::DRAIN && made == 0 && used == 0) { return false; }
        plain.append(scratch[..made]);
        progress.total += made;
        at += used;
        if rc != codecs::DRAIN { break; }
        if c.streaming && plain.len >= 32768 - scratch.len {
            progress.offset = at;
            progress.more = true;
            return true;
        }
    }
    if at != c.response.body.len { return false; }
    progress.offset = 0;
    c.response.body.clear();
    return c.state != https::COMPLETE || (codecs::finish(reader) == 0 && active(cancel, deadline, error));
}
