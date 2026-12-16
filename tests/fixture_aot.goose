// The parent gives this process the two ends of its TLS stream as stdin/stdout.
// Report the test result separately on stderr.
import std;
import os;

fn options(index: i64, buf: u8[:]) -> i64 {
    var text: u8[>..] = [];
    arg(index + 1, text);
    var data: u8[>..] = [];
    if index == 0 { assert(read_file(text[..], data)); }
    else { data.append(text[..]); }
    assert(data.len <= buf.len);
    copy_from(buf[..data.len], data[..]);
    return data.len;
}

fn receive(buf: u8[:]) -> i64 {
    var data: u8[>..] = [];
    // wtime reads the requested count or EOF. Never wait for the next
    // flight. Only the fixture uses record boundaries to batch stdin.
    if !read_stdin(data, 5) { return 0; }
    if data.len == 5 {
        let n = (data[3] as i64) * 256 + data[4];
        if n > 0 && n <= buf.len - 5 { let _ = read_stdin(data, n); }
    }
    copy_from(buf[..data.len], data[..]);
    return data.len;
}

fn transmit(data: const u8[:]) { write_stdout(data); flush_stdout(); }
fn report(data: const u8[:]) { write_stderr(data); }
