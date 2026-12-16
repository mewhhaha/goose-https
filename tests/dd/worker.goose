import std;
import os;
import worker_entry;
import slots;

fn main() {
    var rules: u8[>..] = [];
    var payload: u8[>..] = [];
    arg(2, rules);
    arg(3, payload);
    var role: u8[>..] = [];
    arg(8, role);
    if role[..] == "controller" { controller(rules[..], payload[..]); return; }
    if role[..] == "worker" { process_tasks(); return; }
    var result: u8[>..] = [];
    transfer_one(0, payload[..], rules[..], result);
    write_stderr(result[..]);
}
