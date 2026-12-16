import os;
extern fn options(index: i64, buf: u8[:]) -> i64 = "fixture_option";
extern fn receive(buf: u8[:]) -> i64 = "fixture_read";
extern fn transmit(data: const u8[:]) = "fixture_write";

fn report(data: const u8[:]) { write_stdout(data); }
