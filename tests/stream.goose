import std;
import fixture;
import https;

fn main() {
    var roots: u8[4096] = [0; 4096];
    var option: u8[253] = [0; 253];
    let nr = options(0, roots);
    let nm = options(1, option);
    let mode = option[..nm];
    let limit: i64 = if mode == "large" { 8388609 } else { 6 };
    let upload: i64 = if mode == "large" { 65539 } else { 3 };
    var c = https::Client {};
    var out: u8[>..] = [];
    assert(https::start_stream(c, "fixture.test", 8443, roots[..nr], "POST",
                              "/stream", "", upload, limit, out) == https::HANDSHAKE);
    var buf: u8[18437] = [0; 18437];
    var sent: i64 = 0;
    var seen: i64 = 0;
    while https::active(c) {
        if out.len > 0 { transmit(out[..]); out.clear(); }
        if c.state == https::UPLOADING && mode != "early" {
            let n = if mode == "overrun" { 4 } else { min(c.upload_left, https::MAX_WRITE) };
            for i in n { buf[i] = ((sent + i) % 256) as u8; }
            https::write(c, buf[..n], out);
            sent += n;
            continue;
        }
        let count = receive(buf);
        if count <= 0 { https::stop(c, false); break; }
        https::feed(c, buf[..count], out);
        let batch = c.response.body.len;
        if batch == 0 { continue; }
        assert(batch <= 16384);
        for i in batch { assert(c.response.body[i] == ((seen + i) % 256) as u8); }
        if seen == 0 { report("first\n"); }
        seen += batch;
        assert(c.response.received == seen);
        if mode == "cancel" {
            https::stop(c, true);
            assert(c.state == https::CANCELLED && c.response.body.len == 0);
            break;
        }
        if mode == "undrained" {
            assert(https::feed(c, "", out) == https::STREAM_ERROR);
            break;
        }
        https::consume(c);
        assert(c.response.body.len == 0);
    }
    if out.len > 0 { transmit(out[..]); }
    if mode == "early" {
        assert(c.response.status == 413 && c.upload_left == 3 && sent == 0);
        out.clear();
        assert(https::write(c, "bad", out) == https::COMPLETE && out.len == 0);
    }
    var summary: u8[>..] = [];
    format_int(summary, c.state);
    summary.push(' ');
    format_int(summary, seen);
    summary.push('\n');
    report(summary[..]);
}
