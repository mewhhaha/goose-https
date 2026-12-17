// Minimal host endpoints around the staged js_pump transfer branch.
// Instance IDs are unique for this fixture and never reassigned.
import std;
import binary;
import worker_host;
import linux.poll;
import slots;

struct Instance {
    instance: i64 = 0,
    transfers: i64 = 0,
    pins: i64 = 0,
    aborted: bool = false,
    retiring: bool = false,
}
var js_slots: Instance[256] = [Instance {}; 256];
var delivery: u8[>..] = [];
var delivery_id: i64 = 0;
var delivery_realm: i64 = 0;

fn js_deliver(slot: i64, id: i64, data: const u8[:]) {
    assert(id == delivery_id && delivery_realm == js_slots[slot].instance);
    assert(js_slots[slot].pins > 0 && !js_slots[slot].aborted && delivery.len == 0);
    js_slots[slot].pins -= 1;
    assert(js_slots[slot].pins == js_slots[slot].transfers);
    binary::write_u32le(delivery, data.len as u32);
    delivery.append(data);
    delivery_id = 0;
}

fn abort_instance(slot: i64) {
    assert(js_slots[slot].instance == slot && !js_slots[slot].aborted);
// STAGE_ABORT
    assert(js_slots[slot].pins == 0);
}

fn pump_one(reply: u8[>..]&) -> bool {
// STAGE_PUMP
}

fn resolve_transfer(done: TransferResult&, reply: u8[>..]&) -> TransferSlot {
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
    let live = js_slots[active.realm].instance == active.realm;
    if live && done.bytes.len >= 9 && done.bytes[..9] == "{\"status\"" {
        receipts[done.lane] = active.id;
    }
    if done.parked { resolve_lease(done.lane, active.id, receipts[done.lane] == active.id); }
    let taken = finish_transfer(done.slot);
    binary::write_u32le(reply, active.id as u32);
    binary::write_u32le(reply, active.realm as u32);
    binary::write_u32le(reply, done.slot as u32);
    binary::write_u32le(reply, done.lane as u32);
    if !live { binary::write_u32le(reply, 0); }
    else { delivery_id = taken.id; delivery_realm = taken.realm; }
    return taken;
}
