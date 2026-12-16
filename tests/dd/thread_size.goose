import std;
import os;

var payload: u8[>..] = [];

thread_fn deliver() {
    write_stdout(payload[..]);
}

fn main() {
    read_stdin(payload);
    let id = thread_spawn(deliver);
    payload.clear();
    thread_wait(id);
}
