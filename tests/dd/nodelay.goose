// Only staged into bench_worker. A trusted, temporary wt_socket extension
// implements these operations until the shared Linux host exposes them.
namespace probe;
import std;
import os;
import linux.socket;

fn check(fd: i64) {
    var setting: u8[>..] = [];
    arg(8, setting);
    var empty: u8[0] = [];
    let before = linuxabi::socket(18, fd, 0, empty);
    if arg_count() == 10 && before == 1 && setting[..] == "on" { return; }
    assert(before == 0);
    if setting[..] == "default" { return; }
    assert(setting[..] == "on" || setting[..] == "off");
    let expected: i64 = if setting[..] == "on" { 1 } else { 0 };
    let rc = linuxabi::socket(19, fd, expected, empty);
    assert(rc == 0);
    let after = linuxabi::socket(18, fd, 0, empty);
    assert(after == expected);
}
