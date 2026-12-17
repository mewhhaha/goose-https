// Supervisor only. Each admission owns two independently authenticated,
// fresh nonblocking SOCK_SEQPACKET capabilities. Never open an endpoint
// supplied by an artifact or worker. The nonce correlates packets, it
// does not authenticate the peer. See SPEC D21 for provisioning.
namespace authority;
import std;
import os;
import binary;
import entropy;
import generation;
import publication;
import linux.tcp;
import linux.poll;

const HEADER: i64 = 72;
const IDENTITY: i64 = 113;

fn ready(fd: i64, event: i64, until: i64) -> bool {
    loop {
        let left = linux::remaining_ms(until, clock_ns());
        if left == 0 { return false; }
        let flags = linux::wait_one(fd, event, left);
        if flags == linux::INTR { continue; }
        return flags == event;
    }
}

// A single record per direction. Probe one byte past the expected
// extent so truncation in recv cannot make an oversized packet valid.
fn exchange(fd: i64, op: u8, scope: const u8[:], nonce: const u8[:],
            payload: const u8[:], response: u8[:]) -> bool {
    var packet: u8[>..] = [];
    packet.append("DDAUTH1");
    packet.push(op);
    packet.append(scope);
    packet.append(nonce);
    if packet.len != HEADER || response.len > 2 * generation::SIZE { return false; }
    packet.append(payload);
    let until = clock_ns() + 1000000000;
    if !ready(fd, linux::WRITE, until) || linux::write(fd, packet[..]) != packet.len ||
       !ready(fd, linux::READ, until) { return false; }
    var reply: u8[315] = [0;315];
    let size = HEADER + response.len;
    if linux::read(fd, reply[..size+1]) != size || clock_ns() >= until ||
       reply[..HEADER] != packet[..HEADER] { return false; }
    copy_from(response, reply[HEADER..size]);
    return true;
}

// Only an exact confirmation following local validation and durable
// commit authorizes a launch. After any failure discard both channels.
// Never roll back a rename or submit the transfer on another transport.
fn activate(path: const u8[:], policy_fd: i64, clock_fd: i64, scope: const u8[:],
            identity: const u8[:], artifact: const u8[:], realm: i64,
            rules: const u8[:], receipt: u8[>..]&) -> bool {
    receipt.clear();
    if policy_fd < 3 || clock_fd < 3 || policy_fd == clock_fd ||
       scope.len != 32 || identity.len != IDENTITY { return false; }
    var nonce: u8[32] = [0;32];
    var stamp: u8[8] = [0;8];
    if !entropy::try_random_bytes(nonce) ||
       !exchange(clock_fd, 'T', scope, nonce[..], "", stamp[..]) { return false; }
    let sample, _ = binary::read_i64le(stamp[..],0);
    if !publication::timely(sample,time_ns()/1000000000) { return false; }
    var target: u8[>..] = [];
    target.append(identity);
    target.append(stamp[..]);
    var pair: u8[242] = [0;242];
    if !exchange(policy_fd, 'P', scope, nonce[..], target[..], pair[..]) ||
       pair[generation::SIZE..] != target[..] ||
       !generation::commit(path, pair[..generation::SIZE], target[..], artifact, realm, rules) {
        return false;
    }
    var ack: u8[121] = [0;121];
    if !exchange(policy_fd, 'C', scope, nonce[..], pair[..], ack[..]) ||
       ack[..] != target[..] || !publication::timely(sample,time_ns()/1000000000) { return false; }
    receipt.append(ack[..]);
    return true;
}
