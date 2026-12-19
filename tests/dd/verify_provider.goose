// Test both real verifiers on the same public inputs. No signing or secret keys.
import binary;
import std;
import os;
import ec;
import pv_ec;
import pv_cpu;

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
    let candidate = publicverify::p256();
    loop {
        let header = take(4);
        if header[0] == 0 { break; }
        var out: u8[>..] = [];
        if header[0] == 1 {
            let input = take(24);
            let a = binary::u64le(input[..],0);
            let b = binary::u64le(input[..],8);
            let carry = binary::u64le(input[..],16);
            let hi, lo = cpu::mul_wide(a,b);
            let sum, c = cpu::add_carry(a,b,carry);
            let diff, d = cpu::sub_borrow(a,b,carry);
            for v in [hi,lo,sum,c,diff,d] { binary::write_u64le(out,v); }
        } else {
            assert(header[0] == 2);
            let key = take(header[1] as i64);
            let digest = take(header[2] as i64);
            let raw = take(header[3] as i64);
            let current = bignum::ecdsa_verify_digest(curve,key[..],digest[..],raw[..]);
            let checked = publicverify::ecdsa_verify_digest(candidate,key[..],digest[..],raw[..]);
            out.push(if current { 1 } else { 0 });
            out.push(if checked { 1 } else { 0 });
        }
        write_stdout(out[..]);
    }
    flush_stdout();
}
