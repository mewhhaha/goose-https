// Direct AOT admission boundary. A trusted launcher passes two private
// inherited descriptors and receives only the confirmed policy record.
import std;
import os;
import binary;
import trust;
import authority;

fn admit(receipt: u8[>..]&) -> bool {
    if arg_count() != 2 { return false; }
    var path: u8[>..] = [];
    arg(1, path);
    var request: u8[>..] = [];
    let end = 32 + authority::IDENTITY;
    if !read_stdin(request, end+40) || request.len != end+40 { return false; }
    let policy, _ = binary::read_i64le(request[..], end);
    let clock, _ = binary::read_i64le(request[..], end+8);
    let realm, _ = binary::read_i64le(request[..], end+16);
    let nr, _ = binary::read_i64le(request[..], end+24);
    let n, _ = binary::read_i64le(request[..], end+32);
    if nr <= 0 || nr > 4096 || n <= 0 || n > trustsource::MAX_PEM { return false; }
    var body: u8[>..] = [];
    if !read_stdin(body, n+nr) || body.len != n+nr { return false; }
    return authority::activate(path[..], policy, clock, request[..32], request[32..end],
                               body[nr..], realm, body[..nr], receipt);
}

// No file grant in the watchdog. A successful stdout prefix is
// consumed by the launcher. DD then polls this pipe for closure.
fn watch_owner() {
    var input: u8[>..] = [];
    let size = 40 + authority::TICKET;
    if !read_stdin(input,size) || input.len != size { return; }
    let fd, _ = binary::read_i64le(input[..],0);
    let serial, deadline = authority::claim(fd,input[8..40],input[40..]);
    if serial == 0 { return; }
    var tag: u8[>..] = [];
    binary::write_u64le(tag,serial as u64);
    write_stdout(tag[..]);
    flush_stdout();
    authority::supervise(fd,0,deadline);
}

fn main() {
    if arg_count() == 1 { watch_owner(); return; }
    var receipt: u8[>..] = [];
    if admit(receipt) { write_stdout(receipt[..]); } else { write_stdout("N"); }
    flush_stdout();
}
