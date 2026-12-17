// Offline fixture probe. Return the complete DER set for byte comparison.
import std;
import os;
import trust;
import pool;
import linux.file;

// Compare unaligned views with a repeated pattern, including NULs.
// A changed byte anywhere in either full page or its suffix must miss.
fn check_equality() {
    var a: u8[8210] = [0; 8210];
    var b: u8[8212] = [0; 8212];
    for i in 8209 {
        a[i+1] = i as! u8;
        b[i+3] = i as! u8;
    }
    for n in [0, 1, 7, 8, 4095, 4096, 4097, 8191, 8192, 8209] {
        assert(trustsource::same_source(a[1..1+n], b[3..3+n]));
        assert(!trustsource::same_source(a[1..1+n], b[2..3+n]));
    }
    for i in 8209 {
        b[i+3] ^= 128;
        assert(!trustsource::same_source(a[1..], b[3..]));
        b[i+3] ^= 128;
    }
    assert(trustsource::same_source(a[1..], b[3..]));
}

// Exercise the post-stat read with both stale extents on a real fd.
fn check_extent(path: const u8[:]) {
    var dir = linux::Directory {};
    var file = linux::File {};
    assert(linux::directory(path, dir) == 0);
    assert(linux::open_readonly(dir, "ca-certificates.crt", file) == 0);
    assert(linux::close(dir) == 0);
    var info = linux::FileStat {};
    assert(linux::stat(file, info) == 0);
    var bytes: u8[>..] = [];
    assert(!trustsource::read_extent(file, info.size - 1, bytes) && bytes.len == 0);
    assert(!trustsource::read_extent(file, info.size + 1, bytes) && bytes.len == 0);
    assert(trustsource::read_extent(file, info.size, bytes) && bytes.len == info.size);
    assert(linux::close(file) == 0);
}


fn main() {
    var dir: u8[>..] = [];
    arg(1, dir);
    var s = trustsource::Snapshot {};
    var key: u8[>..] = [];
    if arg_count() == 3 {
        check_extent(dir[..]);
        // Strict D5 hits have a finite window. Exercise the boundary
        // predicate without changing the process clock or TLS verifier.
        assert(trustsource::refresh(s, key, dir[..], false));
        assert(trustsource::refresh(s, key, dir[..], false));
        assert(s.valid_from > 0 && s.valid_until < 9223372036854775807);
        assert(!trustsource::current(s, s.valid_from - 1));
        assert(trustsource::current(s, s.valid_from));
        assert(trustsource::current(s, s.valid_until));
        assert(!trustsource::current(s, s.valid_until + 1));
        let strict = x509::pool_concatenated(s.pool);
        write_stdout(strict[..]);
        return;
    }
    check_equality();
    // Explicit D6 overrides a nonexistent configured distribution source.
    if trustsource::refresh(s, key, dir[..], true, "debian", "/missing") {
        assert(!trustsource::current(s, s.valid_from - 1));
        assert(trustsource::current(s, s.valid_from));
        assert(trustsource::refresh(s, key, dir[..], true));
        let roots = x509::pool_concatenated(s.pool);
        write_stdout(roots[..]);
        // Pinned set contains expired roots. A D6 hit must never satisfy D5.
        assert(!trustsource::refresh(s, key, dir[..], false));
        assert(key.len == 0 && x509::pool_len(s.pool) == 0);
        assert(!trustsource::refresh(s, key, "", true, "unknown", dir[..]));
    } else {
        assert(x509::pool_len(s.pool) == 0);
        write_stderr("rejected\n");
    }
}
