// A single transaction. Input comes from the supervisor, never DD JSON.
import std;
import os;
import generation;
import trust;
import binary;

fn transact() -> bool {
    var path: u8[>..] = [];
    arg(1, path);
    var input: u8[>..] = [];
    let end = generation::SIZE * 2;
    if !read_stdin(input, end+24) || input.len != end+24 { return false; }
    let realm, _ = binary::read_i64le(input[..], end);
    let nr, _ = binary::read_i64le(input[..], end+8);
    let n, _ = binary::read_i64le(input[..], end+16);
    if nr <= 0 || nr > 4096 || n <= 0 || n > trustsource::MAX_PEM { return false; }
    var body: u8[>..] = [];
    if !read_stdin(body, n+nr) || body.len != n+nr { return false; }
    return generation::commit(path[..], input[..generation::SIZE], input[generation::SIZE..end],
                              body[nr..], realm, body[..nr]);
}

fn main() {
    if transact() { write_stdout("Y"); } else { write_stdout("N"); }
    flush_stdout();
}
