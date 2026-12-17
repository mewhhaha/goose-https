// Trusted DD worker binding. Configuration is installed by the admitted
// supervisor, never by an outbound payload. One result per worker process.
namespace ddhttp;
import std;
import os;
import https;
import publication;
import trust;
import worker_http;
import worker_host;
import worker_tcp;
import linux.poll;
import linux.wakeup;
import fixture_dns;

var head = publication::Head {};
var armed = false;
var persistent = false;
var active_policy: i64 = 0;
var budget_ms: i64 = 0;
var assigned = publication::Head {};
var effective: u8[>..] = [];
var raw_head: u8[>..] = [];
var decoded: u8[>..] = [];
var next_sink: i64 = 3;
var active_slot: i64 = -1;

fn configure(epoch: i64, digest: const u8[:]) -> bool {
    if armed || arg_count() != 26 || epoch <= 0 || digest.len != 32 { return false; }
    var mode: u8[>..] = [];
    ddhost::mode(mode);
    if mode[..] != "goose-managed" { return false; }
    let watch_fd = ddhost::generation_watch();
    if linux::wait_one(watch_fd,linux::READ,0) != 0 { return false; }
    head.epoch = epoch;
    head.sample = ddhost::option(6,9223372036854775807);
    copy_from(head.pin[..],digest);
    budget_ms = ddhost::option(5,30000);
    if persistent {
        // Load the complete signed table before DD restores any deployment.
        // Row 7 is the supervisor's admission check, never a default worker.
        var lease = ddtcp::Lease { enabled:true, watch_fd:watch_fd, .. };
        lease.owner.realm = 7;
        lease.owner.head = head;
        lease.owner.rules.append(route::RULES);
        if !ddhost::trust("goose-managed",lease) || ddhost::verified.assignments.len == 0 { return false; }
    }
    armed = budget_ms > 0 && publication::timely(head.sample,time_ns()/1000000000);
    return armed;
}

fn current() -> bool {
    if !armed || linux::wait_one(ddhost::generation_watch(),linux::READ,0) != 0 { return false; }
    let now = time_ns()/1000000000;
    return publication::timely(head.sample,now) && publication::same(head,ddhost::verified.head) &&
           now >= ddhost::snapshot.loaded && now <= ddhost::snapshot.reuse_until &&
           trustsource::current(ddhost::snapshot,now);
}

fn enter(slot: i64, realm: i64, rules: const u8[:], generation: const publication::Head&, deadline: i64) -> bool {
    assert(active_slot < 0 && next_sink == 3);
    if slot < 0 || slot >= 16 || realm <= 0 || (!persistent && realm != 7) || rules != route::RULES || arg_count() != 26 { return false; }
    if linux::wait_one(ddhost::generation_watch(),linux::READ,0) != 0 { return false; }
    if persistent && (!current() || !publication::same(head,generation) || head.sample != generation.sample) { return false; }
    active_policy = realm;
    assigned = generation;
    ddhost::expires = deadline;
    active_slot = slot;
    return true;
}

fn leave() {
    assert(next_sink == 3);
    active_slot = -1;
    active_policy = 0;
    ddhost::expires = 0;
    assigned = publication::Head {};
}

fn close_worker() {
    assert(active_slot < 0 && next_sink == 3);
    assert(effective.len == 0 && raw_head.len == 0 && decoded.len == 0);
    ddhost::verified = publication::Verified {};
    ddhost::snapshot = trustsource::Snapshot {};
    ddhost::source_key.clear();
}

fn cancel(slot: i64, flag: i64) {
    assert(armed && slot >= 0 && slot < 16);
    let fd = ddhost::cancel_fd(slot);
    if flag == 0 { assert(linux::drain(fd) == 0); }
    else { assert(linux::notify(fd) == 0); }
}

fn size(index: i64) -> i64 {
    assert(index == next_sink && index >= 0 && index < 3);
    if index == 0 { return effective.len; }
    if index == 1 { return raw_head.len; }
    return decoded.len;
}

fn take(index: i64, dst: u8[:]) {
    assert(dst.len == size(index));
    if index == 0 { copy_from(dst,effective[..]); effective.clear(); }
    else if index == 1 { copy_from(dst,raw_head[..]); raw_head.clear(); }
    else { copy_from(dst,decoded[..]); decoded.clear(); }
    next_sink += 1;
}

fn perform(method: const u8[:], url: const u8[:], headers: const u8[:], body: const u8[:],
           timeout_ms: i64, redirects: i64, slot: i64) -> i64 {
    assert(next_sink == 3);
    next_sink = 0;
    var client_state = https::Client {};
    var lease = ddtcp::Lease { enabled:true, watch_fd:ddhost::generation_watch(), .. };
    let host, port, _target = outboundclient::endpoint(url);
    if active_slot < 0 || slot != active_slot || redirects != 0 || timeout_ms <= 0 ||
       host != route::NAME || port != 8443 || ddtcp::withdrawn(lease) ||
       !ddtcp::assign(lease,client_state,active_policy,assigned,route::RULES,false) {
        effective.append("unsupported HTTPS request");
        return -1;
    }
    if clock_ns() >= ddhost::expires {
        effective.append("timeout");
        return -1;
    }
    var request = outboundclient::Request { timeout_ms:timeout_ms, follow:false, cancel_slot:slot, .. };
    request.headers.append(headers);
    var response = outboundclient::Response {};
    if !outboundclient::dispatch(request,method,url,body,response,client_state,lease) {
        effective.append(response.error[..]);
        return -1;
    }
    ddtcp::release(lease,client_state);
    if clock_ns() >= ddhost::expires {
        effective.append("timeout");
        return -1;
    }
    if ddtcp::withdrawn(lease) || linux::wait_one(ddhost::cancel_fd(slot),linux::READ,0) != 0 {
        effective.append("cancelled");
        return -1;
    }
    effective.append(response.url[..]);
    raw_head.append(client_state.wire_head[..]);
    decoded.append(response.body[..]);
    return response.status;
}
