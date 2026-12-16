import std;
import os;

var payload: u8[>..] = [];

struct Packet { data: u8[>..] }

thread_fn deliver() {
    write_stdout(payload[..]);
}

fn main() {
    read_stdin(payload);
    let id = thread_spawn(deliver);
    // Verify capture ownership and the independent packed queue limit.
    for i in payload.len { payload[i] = 0; }
    var msg = Packet { data: copy(payload) };
    let fits = payload.len + 8 <= 65536;
    assert(qput(msg) == fits);
    if fits {
        let item = qget<Packet>();
        assert(item.data[..] == payload[..]);
    }
    thread_wait(id);
}
