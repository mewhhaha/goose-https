import dd_common;
import std;
import os;
import binary;
import platform.crypto;
import dd_evp;

fn main() {
    var arg_fd: u8[>..] = [];
    arg(1,arg_fd);
    let fd, valid = parse_i64_decimal(arg_fd[..]);
    assert(valid && fd >= 3);
    var out: u8[>..] = [];
    // Caller-owned buffers must never expose aborted or tentative output.
    var buf: u8[32] = [7;32];
    let zeros: u8[32] = [0;32];
    assert(!ddevp::digest(1,"",buf) && buf[..] == zeros[..]);
    assert(!ddevp::hmac(0,"","",buf));
    assert(!ddevp::gcm(2,16,zeros,zeros[..12],"",zeros[..16],buf));
    assert(!ddevp::gcm(1,16,zeros,zeros[..12],"",zeros,buf));
    // Check failure erasure directly, before the frame decoder discards output.
    var wire: u8[48] = [0;48];
    for n in [4,8,12,13,14,15,16] {
        let size = 32+n;
        assert(ddevp::gcm(1,n,zeros,zeros[..12],"aad",zeros,wire[..size]));
        assert(!ddevp::gcm(0,n,zeros,zeros[..12],"bad",wire[..size],buf));
        assert(buf[..] == zeros[..]);
        wire[size-1] ^= 1;
        assert(!ddevp::gcm(0,n,zeros,zeros[..12],"aad",wire[..size],buf));
        assert(buf[..] == zeros[..]);
    }
    // Check >= 256 B verify-before-decrypt path (AES-128 & AES-256) and failure erasure.
    var big_plain: u8[4096] = [0;4096];
    for i in 4096 { big_plain[i] = ((i * 73 + 19) & 0xff) as! u8; }
    var big_wire: u8[4112] = [0;4112];
    var big_out: u8[4096] = [0;4096];
    let big_zero: u8[4096] = [0;4096];
    for klen in [16,32] {
        for plen in [256,512,1024,4096] {
            for n in [4,8,12,16] {
                let wlen = plen + n;
                assert(ddevp::gcm(1,n,zeros[..klen],zeros[..12],"big-aad",big_plain[..plen],big_wire[..wlen]));
                assert(ddevp::gcm(0,n,zeros[..klen],zeros[..12],"big-aad",big_wire[..wlen],big_out[..plen]));
                assert(big_out[..plen] == big_plain[..plen]);
                assert(!ddevp::gcm(0,n,zeros[..klen],zeros[..12],"bad-aad",big_wire[..wlen],big_out[..plen]));
                assert(big_out[..plen] == big_zero[..plen]);
                big_wire[wlen-1] ^= 1;
                assert(!ddevp::gcm(0,n,zeros[..klen],zeros[..12],"big-aad",big_wire[..wlen],big_out[..plen]));
                assert(big_out[..plen] == big_zero[..plen]);
                big_wire[wlen-1] ^= 1;
                big_wire[plen/2] ^= 1;
                assert(!ddevp::gcm(0,n,zeros[..klen],zeros[..12],"big-aad",big_wire[..wlen],big_out[..plen]));
                assert(big_out[..plen] == big_zero[..plen]);
                big_wire[plen/2] ^= 1;
            }
        }
    }
    assert(!ddevp::gcm(0,6,zeros,zeros[..12],"aad",wire[..38],buf));
    assert(!ddevp::pbkdf2(2,-1,"","",buf));
    assert(!ddevp::hkdf(1,"","","",buf));
    var scratch: u8[>..] = [];
    scratch.resize(32,9);
    ddevp::discard(scratch);
    assert(scratch.len == 0);
    loop {
        var header: u8[>..] = [];
        if !read_stdin(header,6) || header.len == 0 { break; }
        assert(header.len == 6);
        let n: i64 = binary::u32le(header[..],2);
        assert(n <= 65537);
        var input: u8[>..] = [];
        if n > 0 { assert(read_stdin(input,n) && input.len == n); }
        let deadline = clock_ns() + (if header[1] == 1 { 0 } else if header[1] == 2 { 1000000 } else { 3000000000 });
        let ok = webcrypto::run(header[0] as i64,input[..],out,fd,deadline);
        assert(ok || out.len == 0);
        var reply: u8[>..] = [];
        reply.push(if ok { 1 } else { 0 });
        binary::write_u32le(reply,out.len as u32);
        write_stdout(reply[..]);
        write_stdout(out[..]);
        flush_stdout();
        ddevp::discard(input);
    }
    ddevp::discard(out);
}
