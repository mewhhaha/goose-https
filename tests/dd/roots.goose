// Offline fixture probe. Return the complete DER set for byte comparison.
import std;
import os;
import trust;

fn main() {
    var dir: u8[>..] = [];
    arg(1, dir);
    var roots: u8[>..] = [];
    if trustsource::load(dir[..], roots, true) { write_stdout(roots[..]); }
    else {
        assert(roots.len == 0);
        write_stderr("rejected\n");
    }
}
