// Isolated storage costs. Never install a cache or share live request state.
import std;
import os;
import pool;

fn load_pool(path: const u8[:]) -> x509::CertPool {
    var der: u8[>..] = [];
    assert(read_file(path, der));
    let p, ok = x509::pool_of(der);
    assert(ok && x509::pool_len(p) == 1);
    return p;
}

fn trust(path: const u8[:], initial: const x509::CertPool&, cached: bool) -> i64 {
    let start = clock_ns();
    let p = if cached { copy(initial) } else { load_pool(path) };
    let elapsed = clock_ns() - start;
    assert(x509::pool_len(p) == 1 && p.data[..] == initial.data[..]);
    return elapsed;
}

fn append_four(out: u8[>..]&, expected: const u8[:]) -> i64 {
    let start = clock_ns();
    out.clear();
    for i in 4 { out.append(expected[i*16384..(i+1)*16384]); }
    let elapsed = clock_ns() - start;
    assert(out[..] == expected);
    return elapsed;
}

fn fresh(expected: const u8[:]) -> i64 {
    var data: u8[>..] = [];
    return append_four(data, expected);
}

fn main() {
    var path: u8[>..] = [];
    arg(1, path);
    let initial = load_pool(path[..]);
    var expected: u8[>..] = [];
    for i in 65536 { expected.push((i % 256) as! u8); }
    var scratch: u8[>..] = [];
    let _ = append_four(scratch, expected[..]);
    for i in 102 {
        var reload = 0;
        var clone = 0;
        var grow = 0;
        var refill = 0;
        if i % 2 == 0 {
            reload = trust(path[..], initial, false);
            clone = trust(path[..], initial, true);
            grow = fresh(expected[..]);
            refill = append_four(scratch, expected[..]);
        } else {
            clone = trust(path[..], initial, true);
            reload = trust(path[..], initial, false);
            refill = append_four(scratch, expected[..]);
            grow = fresh(expected[..]);
        }
        if i >= 2 { print(reload, " ", clone, " ", grow, " ", refill); }
    }
}
