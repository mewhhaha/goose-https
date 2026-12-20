// Offline fixture probe. Return the complete DER set for byte comparison.
import std;
import os;
import trust;
import pool;
import linux.file;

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


// Compare an independently supplied binary extent against the granted
// regular file. Cover every tail length modulo a word and EOF explicitly.
fn check_match(path: const u8[:]) {
    var dir = linux::Directory {};
    var file = linux::File {};
    assert(linux::directory(path, dir) == 0);
    assert(linux::open_readonly(dir, "ca-certificates.crt", file) == 0);
    // The host rejects a directory and an invalid file even before
    // comparing the candidate bytes. A nonempty output is never a hit.
    assert(trustsource::file_equal("x", dir.handle-1) < 0);
    assert(linux::close(dir) == 0);
    let fd = file.handle - 1;
    var data: u8[>..] = [];
    assert(trustsource::read_snapshot(file, data, ""));
    assert(data.len > 0 && data.len <= trustsource::MAX_PEM);
    assert(trustsource::file_equal(data[..], fd) == 1);
    var occupied: u8[>..] = [];
    occupied.push(1);
    assert(!trustsource::read_snapshot(file, occupied, data[..]) && occupied.len == 1);
    assert(trustsource::file_equal(data[..0], fd) < 0);
    assert(trustsource::file_equal(data[..], -1) < 0);
    if data.len > 1 {
        assert(trustsource::file_equal(data[..data.len-1], fd) == 0);
    }
    for i in [0, 1, 7, 8, 4095, 4096, 4097, 8191, 8192, 8193,
              16383, 16384, 16385, 262143, 262144, 262145, 524287, 524288, 524289,
              data.len / 2, data.len - 1] {
        if i >= data.len { continue; }
        data[i] ^= 128;
        assert(trustsource::file_equal(data[..], fd) == 0);
        data[i] ^= 128;
    }
    // Check each byte position within the first and last 64-byte
    // chunks, and matching bits in adjacent words across a page edge.
    for index in 64 {
        for pos in [index, data.len-64+index] {
            if pos < 0 || pos >= data.len { continue; }
            data[pos] ^= 1;
            assert(trustsource::file_equal(data[..], fd) == 0);
            data[pos] ^= 1;
        }
    }
    for start in [0, 56, 4088] {
        if start+8 >= data.len { continue; }
        data[start] ^= 64;
        data[start+8] ^= 64;
        assert(trustsource::file_equal(data[..], fd) == 0);
        data[start+8] ^= 64;
        data[start] ^= 64;
    }
    var out: u8[>..] = [];
    assert(trustsource::read_snapshot(file, out, data[..]) && out.len == 0);
    data[data.len-1] ^= 1;
    assert(trustsource::read_snapshot(file, out, data[..]) && out.len == data.len);
    write_stdout(out[..]);
    data.push(0);
    if data.len > trustsource::MAX_PEM {
        assert(trustsource::file_equal(data[..], fd) < 0);
    } else {
        assert(trustsource::file_equal(data[..], fd) == 0);
    }
    assert(linux::close(file) == 0);
    assert(trustsource::file_equal(out[..], fd) < 0);
}


fn main() {
    var dir: u8[>..] = [];
    arg(1, dir);
    var s = trustsource::Snapshot {};
    var key: u8[>..] = [];
    if arg_count() == 3 {
        var mode: u8[>..] = [];
        arg(2,mode);
        if mode[..] == "match" { check_match(dir[..]); return; }
        if mode[..] == "installed" {
            if !trustsource::refresh(s,key,dir[..],true) {
                write_stderr("rejected\n");
                return;
            }
            let der = x509::pool_concatenated(s.pool);
            write_stdout(der[..]);
            return;
        }
        if mode[..] == "fault" {
            assert(trustsource::refresh(s, key, dir[..], false));
            assert(s.generation == 1);
            if !trustsource::refresh(s, key, dir[..], false) {
                assert(key.len == 0 && x509::pool_len(s.pool) == 0);
                write_stderr("rejected\n");
                return;
            }
            var tag: u8[>..] = [];
            format(tag, "gen=", s.generation, "\n");
            write_stderr(tag[..]);
            let der = x509::pool_concatenated(s.pool);
            write_stdout(der[..]);
            return;
        }
        check_extent(dir[..]);
        // Strict D5 hits have a finite window. Exercise the boundary
        // predicate without changing the process clock or TLS verifier.
        assert(trustsource::refresh(s, key, dir[..], false));
        assert(trustsource::refresh(s, key, dir[..], false));
        assert(s.generation == 1);
        // A byte hit cannot extend the lifetime of the previous snapshot.
        s.reuse_until = 0;
        assert(trustsource::refresh(s, key, dir[..], false) && s.generation == 2);
        s.loaded = 9223372036854775807;
        assert(trustsource::refresh(s, key, dir[..], false) && s.generation == 3);
        assert(s.valid_from > 0 && s.valid_until < 9223372036854775807);
        assert(!trustsource::current(s, s.valid_from - 1));
        assert(trustsource::current(s, s.valid_from));
        assert(trustsource::current(s, s.valid_until));
        assert(!trustsource::current(s, s.valid_until + 1));
        let strict = x509::pool_concatenated(s.pool);
        write_stdout(strict[..]);
        return;
    }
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
