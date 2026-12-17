// Closed test route only. A DNS-over-TCP exchange for one absolute A
// question and one canonical compressed answer. Never consult OS DNS.
namespace route;
import std;
import os;
import entropy;
import linux.tcp;
import linux.poll;
import linux.fd;
import worker_tcp;

let NAME: const u8[:] = "fixture.test";
let RULES: const u8[:] = "fixture.test:8443\n";
let QUESTION: u8[18] = [7,102,105,120,116,117,114,101,4,116,101,115,116,0,0,1,0,1];
let ANSWER: u8[8] = [132,0,0,1,0,1,0,0];
let RECORD: u8[12] = [192,12,0,1,0,1,0,0,0,0,0,4];

fn permit(ip: const u8[:], physical: i64, expected: i64) -> bool {
    return ip == linux::LOOPBACK && physical == expected && physical > 0 && physical <= 65535;
}

fn exchange(fd: i64, cancel: i64, watch_fd: i64, deadline: i64, ip: u8[:], error: u8[>..]&) -> bool {
    var query: u8[32] = [0;32];
    query[1] = 30;
    query[7] = 1;
    if !entropy::try_random_bytes(query[2..4]) { return false; }
    copy_from(query[14..], QUESTION);
    if !ddtcp::await_io(fd,linux::WRITE,cancel,watch_fd,deadline,error) || linux::socket_error(fd) != 0 { return false; }
    var pos: i64 = 0;
    while pos < query.len {
        if !ddtcp::await_io(fd,linux::WRITE,cancel,watch_fd,deadline,error) { return false; }
        let n = linux::write(fd,query[pos..]);
        if n == linux::INTR || n == linux::AGAIN { continue; }
        if n <= 0 { return false; }
        pos += n;
    }
    var reply: u8[48] = [0;48];
    pos = 0;
    while pos < reply.len {
        if !ddtcp::await_io(fd,linux::READ,cancel,watch_fd,deadline,error) { return false; }
        let n = linux::read(fd,reply[pos..]);
        if n == linux::INTR || n == linux::AGAIN { continue; }
        if n <= 0 { return false; }
        pos += n;
        if pos >= 2 && (reply[0] != 0 || reply[1] != 46) { return false; }
    }
    if reply[2..4] != query[2..4] || reply[4..12] != ANSWER || reply[12] != 0 || reply[13] != 0 ||
       reply[14..32] != QUESTION || reply[32..44] != RECORD || reply[44..] != linux::LOOPBACK { return false; }
    copy_from(ip, reply[44..]);
    return true;
}

fn resolve(host: const u8[:], logical: i64, dns: i64, cancel: i64, watch_fd: i64, deadline: i64,
           ip: u8[:], error: u8[>..]&) -> bool {
    if host != NAME || logical != 8443 || dns <= 0 || dns > 65535 || ip.len != 4 ||
       watch_fd < 3 || cancel < 3 { return false; }
    if clock_ns() >= deadline { error.append("timeout"); return false; }
    if linux::wait_one(cancel,linux::READ,0) != 0 || linux::wait_one(watch_fd,linux::READ,0) != 0 {
        error.append("cancelled");
        return false;
    }
    let fd = linux::start_connect(linux::LOOPBACK,dns);
    if fd < 0 { return false; }
    let ok = exchange(fd,cancel,watch_fd,deadline,ip,error);
    let _ = linux::close(fd);
    return ok;
}
