import std;
import os;

struct Transfer {
    slot: i64 = -1,
    split: i64 = 0,
    bytes: u8[>..] = [],
}

thread_fn transfer_worker() {
    let task = qget<Transfer>();
    assert(task.slot == 4 && task.bytes[..] == "probe");
    write_stdout("received\n");
}

fn main() {
    qlimit<Transfer>(16);
    let worker = thread_spawn(transfer_worker);
    var task = Transfer { slot: 4, .. };
    task.bytes.append("probe");
    assert(qput(task));
    thread_wait(worker);
}
