import std;
import os;
import worker_entry;

fn main() {
    var rules: u8[>..] = [];
    var payload: u8[>..] = [];
    arg(2, rules);
    arg(3, payload);
    var result: u8[>..] = [];
    transfer_one(0, payload[..], rules[..], result);
    write_stderr(result[..]);
}
