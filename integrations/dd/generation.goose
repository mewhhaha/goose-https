// Supervisor only. The owner supplies an exclusive directory and an
// independent current commitment. Workers never receive this file grant.
namespace generation;
import std;
import os;
import binary;
import linux.file;
import trust;
import publication;

// magic | epoch | signed artifact digest | signer | reliable time floor
const SIZE: i64 = 121;
fn admissible(old: const u8[:], next: const u8[:], now: i64) -> bool {
    if old.len != SIZE || next.len != SIZE || old[..8] != "DDSTv01\n" ||
       next[..8] != old[..8] || old[48] != 4 || next[48] != 4 { return false; }
    let previous, _ = binary::read_i64le(old, 8);
    let epoch, _ = binary::read_i64le(next, 8);
    let floor, _ = binary::read_i64le(old, 113);
    let sample, _ = binary::read_i64le(next, 113);
    return previous > 0 && floor > 0 && sample >= floor && publication::timely(sample, now) &&
           (epoch > previous || (epoch == previous && old[..113] == next[..113]));
}

fn persist(dir: const linux::Directory&, record: const u8[:]) -> bool {
    // An interrupted prepare is never considered a committed record.
    let stale = linux::unlink(dir, "pending");
    if stale != 0 && stale != -2 { return false; }
    var file = linux::File {};
    if linux::open_file(dir, "pending", file, true) != 0 { return false; }
    let n, rc = linux::write_at(file, 0, record);
    let saved = rc == 0 && n == record.len && linux::sync(file) == 0;
    if linux::close(file) != 0 || !saved { return false; }
    // wt_mutate operation 3 is renameat in the pinned Linux runner.
    let fd = dir.handle - 1;
    if linux::mutate_at("pending", "current", fd, fd, 3) != 0 { return false; }
    return linux::sync(dir) == 0;
}

fn commit(path: const u8[:], anchor: const u8[:], next: const u8[:],
          artifact: const u8[:], realm: i64, rules: const u8[:]) -> bool {
    if !admissible(anchor, next, time_ns()/1000000000) ||
       realm <= 0 || rules.len == 0 || rules.len > 4096 { return false; }
    let epoch, _ = binary::read_i64le(next, 8);
    let sample, _ = binary::read_i64le(next, 113);
    var owner = publication::Owner { realm: realm, .. };
    owner.head.epoch = epoch;
    owner.head.sample = sample;
    copy_from(owner.head.pin[..], next[16..48]);
    owner.rules.append(rules);
    var snapshot = trustsource::Snapshot {};
    var verified = publication::Verified {};
    var key: u8[>..] = [];
    if !publication::validate(snapshot, key, verified, artifact, next[48..113], owner) { return false; }
    var dir = linux::Directory {};
    if linux::directory(path, dir) != 0 { return false; }
    var file = linux::File {};
    var ok = false;
    if linux::open_readonly(dir, "current", file) == 0 {
        var record: u8[122] = [0; 122];
        let count, rc = linux::read_at(file, 0, record[..]);
        ok = linux::close(file) == 0 && rc == 0 && count == SIZE &&
             record[..SIZE] == anchor && admissible(anchor, next, time_ns()/1000000000) &&
             persist(dir, next);
    }
    if linux::close(dir) != 0 || !ok { return false; }
    let ready = time_ns()/1000000000;
    return publication::timely(sample, ready) && ready <= snapshot.reuse_until &&
           trustsource::current(snapshot, ready);
}
