// Scoped streaming relay in the staged DD host. A worker waits for credit
// before the next TLS read. No queue message owns a descriptor or pointer.
import std;
import linux.wakeup;
import linux.poll;
import https;
import content;

struct RelayPart {
    serial: i64 = 0,
    slot: i64 = 0,
    lane: i64 = 0,
    data: u8[>..] = [],
}
// Worker-local observations. Return them only on the tagged terminal
// packet, including when no downstream response ever became available.
var short_upload = false;
var unfinished_upload = false;
var relay_coded = false;
var relay_expiry: i64 = 0;
var relay_owner = RelayPart {};
var relay_wake: i64 = -1;

fn offer_part(c: https::Client&, body: coding::Content&, cancel: i64) -> bool {
    if c.response.status >= 200 && c.response.status != 200 { return false; }
    if !relay_coded && body.kind != 0 { return false; }
    var part = copy(relay_owner);
    if body.kind != 0 {
        if body.plain.len > 32768 { return false; }
        part.data.append(body.plain[..]);
        body.plain.clear();
    } else {
        if c.response.body.len > 49152 { return false; }
        part.data.append(c.response.body[..]);
        https::consume(c);
    }
    if part.data.len == 0 { return true; }
    if c.response.status != 200 || linux::wait_one(cancel,linux::READ,0) != 0 { return false; }
    assert(qput(part));
    assert(linux::notify(relay_wake) == 0);
    assert(decision(part.lane) == part.serial);
    return linux::wait_one(cancel, linux::READ, 0) == 0;
}
