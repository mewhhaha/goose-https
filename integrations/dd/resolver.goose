// Recursive DNS over a trusted resolver connection. Never interpret glue
// as an address for the requested host. The caller owns sockets and policy.
namespace resolver;
import std;

const A: i64 = 1;
const AAAA: i64 = 28;
const MAX_PACKET: i64 = 65535;
const MAX_RECORDS: i64 = 128;

fn u16be(data: const u8[:], pos: i64) -> i64 {
    return (data[pos] as i64)*256 + (data[pos+1] as i64);
}

fn fold(c: u8) -> u8 {
    if c >= 'A' && c <= 'Z' { return c+32; }
    return c;
}

// The caller has validated the DNS hostname for SNI. Return a complete
// wire query without the TCP length word.
fn question(host: const u8[:], id: const u8[:], out: u8[>..]&, kind: i64 = A) -> bool {
    if kind != A && kind != AAAA { return false; }
    if host.len == 0 || host.len > 253 || id.len != 2 || out.len != 0 { return false; }
    out.append(id);
    out.append("\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00");
    var start: i64 = 0;
    for pos in host.len+1 {
        if pos < host.len && host[pos] != '.' { continue; }
        if pos == start || pos-start > 63 { return false; }
        out.push((pos-start) as u8);
        for c in host[start..pos] { out.push(fold(c)); }
        start = pos+1;
    }
    out.append("\x00\x00");
    out.push(kind as u8);
    out.append("\x00\x01");
    return true;
}

// Keep length-prefixed labels to prevent embedded dots changing identity.
// A compressed suffix must end before its pointer. Bound pointer work too.
fn name(packet: const u8[:], start: i64, out: u8[>..]&) -> i64 {
    out.clear();
    var pos = start;
    var limit = packet.len;
    var end: i64 = 0;
    var hops: i64 = 0;
    while pos < limit {
        let n = packet[pos] as i64;
        if n >= 192 {
            if pos+2 > limit || hops >= 32 { return -1; }
            let target = u16be(packet,pos) & 16383;
            if target < 12 || target >= pos { return -1; }
            if end == 0 { end = pos+2; }
            limit = pos;
            pos = target;
            hops += 1;
            continue;
        }
        if n > 63 || pos+1+n > limit || out.len+1+n > 255 { return -1; }
        out.push(n as u8);
        pos += 1;
        if n == 0 { return if end > 0 { end } else { pos }; }
        for c in packet[pos..pos+n] { out.push(fold(c)); }
        pos += n;
    }
    return -1;
}

struct Answer {
    owner: i64 = 0,
    data: i64 = 0,
    kind: i64 = 0,
}

// Only accept complete standard responses for this exact question.
// Follow a bounded CNAME chain inside the answer section, in any order.
fn addresses(packet: const u8[:], query: const u8[:], out: u8[>..]&) -> bool {
    if packet.len < query.len || packet.len > MAX_PACKET || query.len < 19 ||
       packet[..2] != query[..2] || (u16be(packet,2) & 0xfa4f) != 0x8000 ||
       u16be(packet,4) != 1 || packet[12..query.len] != query[12..] || out.len != 0 { return false; }
    let requested = u16be(query,query.len-4);
    if (requested != A && requested != AAAA) || u16be(query,query.len-2) != 1 { return false; }
    let width: i64 = if requested == AAAA { 16 } else { 4 };
    let count = u16be(packet,6);
    let total = count+u16be(packet,8)+u16be(packet,10);
    if count == 0 || total > MAX_RECORDS { return false; }
    var entries: Answer[>..] = [];
    var owner: u8[>..] = [];
    var pos = query.len;
    for i in total {
        let start = pos;
        pos = name(packet,pos,owner);
        if pos < 0 || pos+10 > packet.len { return false; }
        let kind = u16be(packet,pos);
        let class_id = u16be(packet,pos+2);
        let size = u16be(packet,pos+8);
        pos += 10;
        if pos+size > packet.len { return false; }
        if i < count && class_id == 1 && (kind == requested || kind == 5) {
            if kind == requested && size != width { return false; }
            if kind == 5 && name(packet,pos,owner) != pos+size { return false; }
            entries.push(Answer { start,pos,kind });
        }
        pos += size;
    }
    if pos != packet.len { return false; }
    var want: u8[>..] = [];
    want.append(query[12..query.len-4]);
    var found: u8[>..] = [];
    for _ in 17 {
        var alias: i64 = 0;
        for entry in entries {
            if name(packet,entry.owner,owner) < 0 { return false; }
            if owner[..] != want[..] { continue; }
            if entry.kind == 5 {
                if alias != 0 { return false; }
                alias = entry.data;
            } else { found.append(packet[entry.data..entry.data+width]); }
        }
        if found.len != 0 {
            if alias != 0 { return false; }
            out.append(found);
            return true;
        }
        if alias == 0 || name(packet,alias,want) < 0 { return false; }
    }
    return false;
}
