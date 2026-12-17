// Offline fixture probe. Return the complete DER set for byte comparison.
import std;
import os;
import trust;
import pool;

fn main() {
    var dir: u8[>..] = [];
    arg(1, dir);
    var s = trustsource::Snapshot {};
    var key: u8[>..] = [];
    if arg_count() == 3 {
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
