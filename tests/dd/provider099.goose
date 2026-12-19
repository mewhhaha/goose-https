// Direct public verification only. The driver supplies checked public inputs.
import bignum.ec;
import os;
import std;

fn take(n: i64) -> u8[>..] {
    var data: u8[>..] = [];
    assert(n >= 0 && n <= 256);
    while data.len < n {
        var part: u8[>..] = [];
        assert(read_stdin(part,n-data.len) && part.len > 0);
        data.append(part[..]);
    }
    return data;
}

fn main() {
    let curve = bignum::p256();
    loop {
        let header = take(4);
        if header[0] == 0 { break; }
        assert(header[0] == 2);
        let key = take(header[1] as i64);
        let digest = take(header[2] as i64);
        let raw = take(header[3] as i64);
        let ok = bignum::ecdsa_verify_digest(curve,key[..],digest[..],raw[..]);
        var out: u8[1] = [if ok { 1 } else { 0 }];
        write_stdout(out[..]);
    }
    flush_stdout();
}
