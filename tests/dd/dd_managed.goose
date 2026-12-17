// Opt-in DD supervisor fixture. Only the supervisor controls this pipe.
// Policy head, realm and rules are never extracted from the request JSON.
import std;
import os;
import binary;
import worker_host;
import fallback;
import slots;
import publication;
import linux.poll;
import linux.wakeup;
import pump;

fn advance(floor: i64) -> bool {
    var command: u8[>..] = [];
    assert(ddhost::exact(command, 40));
    let epoch, ok = binary::read_i64le(command[..], 0);
    if !ok || policy_head.sample <= 0 || floor <= 0 || epoch < floor || epoch <= policy_head.epoch || transfer_count != 0 {
        return false;
    }
    // A successful publication is a barrier. No old worker may retain
    // an idle socket, snapshot or pending receipt across this assignment.
    if transfer_threads.len > 0 {
        stop_transfers();
        transfer_threads.clear();
        receipts = [0; 4];
    }
    policy_head.epoch = epoch;
    copy_from(policy_head.pin[..], command[8..]);
    return true;
}

fn submit(realm: i64) -> i64 {
    var header: u8[>..] = [];
    assert(ddhost::exact(header, 16));
    let nr, ok = binary::read_u32le(header[..], 0);
    let nb, valid = binary::read_u32le(header[..], 4);
    assert(ok && valid && nr <= 4096 && nb <= 57344);
    var rules: u8[>..] = [];
    var pay: u8[>..] = [];
    assert(ddhost::exact(rules, nr as i64) && ddhost::exact(pay, nb as i64));
    if policy_head.epoch <= 0 || realm <= 0 { return 0; }
    let sample, _ = binary::read_i64le(header[..], 8);
    if sample < policy_head.sample || !publication::timely(sample, time_ns()/1000000000) { return 0; }
    policy_head.sample = sample;
    if js_slots[realm].aborted { return 0; }
    let id = submit_transfer(realm, rules[..], pay[..]);
    if id > 0 {
        js_slots[realm].instance = realm;
        js_slots[realm].pins += 1;
        js_slots[realm].transfers += 1;
    }
    return id;
}

// The trusted harness writes complete commands and waits for each
// response. Control loss wins even if a completion is also readable.
fn readable(fd: i64, watch_fd: i64, timeout: i64) -> bool {
    var set = linux::PollSet {};
    assert(linux::watch(set,fd,linux::READ) == 0);
    if watch_fd >= 0 { assert(linux::watch(set,watch_fd,linux::READ) == 1); }
    loop {
        let n = linux::wait(set,timeout);
        if n == linux::INTR { continue; }
        return n > 0 && (watch_fd < 0 || linux::ready(set,1) == 0) && linux::ready(set,0) == linux::READ;
    }
}

fn collect(reply: u8[>..]&, watch_fd: i64) -> bool {
    while !pump_one(reply) {
        // During shutdown notifications can coalesce. The queue is the
        // source of truth. Wait for the next worker if nothing was ready.
        if !readable(ddhost::option(8,2147483647),watch_fd,5000) { return false; }
        assert(linux::drain(ddhost::option(8, 2147483647)) == 0);
    }
    reply.append(delivery[..]);
    delivery.clear();
    assert(delivery_id == 0);
    return true;
}

fn main() {
    var mode: u8[>..] = [];
    ddhost::mode(mode);
    assert(mode[..] == "goose-managed" && (arg_count() == 25 || arg_count() == 26));
    var watch_fd: i64 = -1;
    if arg_count() == 26 {
        watch_fd = ddhost::option(25,2147483647);
        assert(watch_fd >= 3);
    }
    let floor = ddhost::option(2, 9223372036854775807);
    policy_head.sample = ddhost::option(6, 9223372036854775807);
    loop {
        if watch_fd >= 0 && !readable(0,watch_fd,-1) { break; }
        var cmd: u8[>..] = [];
        if !ddhost::exact(cmd, 3) { break; }
        let realm = cmd[1] as i64;
        var reply: u8[>..] = [];
        if cmd[0] == 's' { binary::write_u32le(reply, submit(realm) as u32); }
        else if cmd[0] == 'u' { binary::write_u32le(reply, if advance(floor) { 1 } else { 0 }); }
        else if cmd[0] == 'x' { abort_instance(realm); }
        else if cmd[0] == 'c' { cancel_transfer(realm, cmd[2] as i64); }
        else { assert(cmd[0] == 'f' && transfer_count > 0); if !collect(reply,watch_fd) { break; } }
        binary::write_u32le(reply, transfer_count as u32);
        write_stdout(reply[..]);
        flush_stdout();
    }
    for active in transfer_slots {
        if active.id > 0 { cancel_transfer(active.realm, active.id); }
    }
    while transfer_count > 0 {
        var discarded: u8[>..] = [];
        assert(collect(discarded,-1));
    }
    stop_transfers();
    assert(transfer_count == 0);
}
