// Scoped identity relay in the staged DD host. A worker waits for credit
// before the next TLS read. No queue message owns a descriptor or pointer.
import std;
import linux.wakeup;
import linux.poll;
import https;

struct RelayPart {
    serial: i64 = 0,
    slot: i64 = 0,
    lane: i64 = 0,
    data: u8[>..] = [],
}
var relay_expiry: i64 = 0;
var relay_owner = RelayPart {};
var relay_wake: i64 = -1;

fn offer_part(c: https::Client&, cancel: i64) -> bool {
    if c.response.status >= 200 && c.response.status != 200 { return false; }
    if c.response.body.len == 0 { return true; }
    if c.response.body.len > 49152 || c.response.status != 200 { return false; }
    var part = copy(relay_owner);
    part.data.append(c.response.body[..]);
    https::consume(c);
    assert(qput(part));
    assert(linux::notify(relay_wake) == 0);
    assert(decision(part.lane) == part.serial);
    return linux::wait_one(cancel, linux::READ, 0) == 0;
}
