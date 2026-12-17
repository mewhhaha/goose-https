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

fn advance(floor: i64) -> bool {
    var command: u8[>..] = [];
    assert(ddhost::exact(command, 40));
    let epoch, ok = binary::read_i64le(command[..], 0);
    if !ok || floor <= 0 || epoch < floor || epoch <= policy_head.epoch || transfer_count != 0 {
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
    assert(ddhost::exact(header, 8));
    let nr, ok = binary::read_u32le(header[..], 0);
    let nb, valid = binary::read_u32le(header[..], 4);
    assert(ok && valid && nr <= 4096 && nb <= 57344);
    var rules: u8[>..] = [];
    var pay: u8[>..] = [];
    assert(ddhost::exact(rules, nr as i64) && ddhost::exact(pay, nb as i64));
    if policy_head.epoch <= 0 || realm <= 0 { return 0; }
    return submit_transfer(realm, rules[..], pay[..]);
}

fn collect(reply: u8[>..]&) {
    var done = qget<TransferResult>();
    assert(done.lane >= 0 && done.lane < 4 && done.slot >= 0 && done.slot < OUTBOUND_LIMIT);
    assert(done.serial > 0 && transfer_slots[done.slot].id == done.serial);
    let active = transfer_slots[done.slot];
    // A cancel can arrive after qput but before delivery. It still revokes
    // the result and cannot authorize a socket on the next assignment.
    if linux::wait_one(ddhost::cancel_fd(done.slot), linux::READ, 0) != 0 {
        done.bytes.clear();
        done.bytes.append("{\"error\":\"cancelled\"}");
    }
    receipts[done.lane] = 0;
    if done.bytes.len >= 9 && done.bytes[..9] == "{\"status\"" {
        receipts[done.lane] = active.id;
    }
    if done.parked { resolve_lease(done.lane, active.id, receipts[done.lane] == active.id); }
    let _ = finish_transfer(done.slot);
    binary::write_u32le(reply, active.id as u32);
    binary::write_u32le(reply, active.realm as u32);
    binary::write_u32le(reply, done.slot as u32);
    binary::write_u32le(reply, done.lane as u32);
    binary::write_u32le(reply, done.bytes.len as u32);
    reply.append(done.bytes[..]);
}

fn main() {
    var mode: u8[>..] = [];
    ddhost::mode(mode);
    assert(mode[..] == "goose-managed" && arg_count() == 25);
    let floor = ddhost::option(2, 9223372036854775807);
    loop {
        var cmd: u8[>..] = [];
        if !ddhost::exact(cmd, 3) { break; }
        let realm = cmd[1] as i64;
        var reply: u8[>..] = [];
        if cmd[0] == 's' { binary::write_u32le(reply, submit(realm) as u32); }
        else if cmd[0] == 'u' { binary::write_u32le(reply, if advance(floor) { 1 } else { 0 }); }
        else if cmd[0] == 'c' { cancel_transfer(realm, cmd[2] as i64); }
        else { assert(cmd[0] == 'f' && transfer_count > 0); collect(reply); }
        binary::write_u32le(reply, transfer_count as u32);
        write_stdout(reply[..]);
        flush_stdout();
    }
    for active in transfer_slots {
        if active.id > 0 { cancel_transfer(active.realm, active.id); }
    }
    while transfer_count > 0 {
        var discarded: u8[>..] = [];
        collect(discarded);
    }
    stop_transfers();
    assert(transfer_count == 0);
}
