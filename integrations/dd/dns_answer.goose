// A bounded, non-recursive A lookup. No sockets, caches or ambient resolver.
// The host owns the absolute wire question and up to eight IPv4 pins, in
// preference order. A response can narrow this set but never expand it.
namespace dnsanswer;
import std;

const MAX_REPLY: i64 = 512;
const MAX_RECORDS: i64 = 8;

fn select_a(packet: const u8[:], id: const u8[:], question: const u8[:],
            pins: const u8[:], dst: u8[:]) -> bool {
    if packet.len < 12 || packet.len > MAX_REPLY || id.len != 2 || dst.len != 4 ||
       pins.len == 0 || pins.len > 4*MAX_RECORDS || pins.len % 4 != 0 ||
       question.len < 7 || question.len > 259 { return false; }
    let end = question.len-4;
    if question[end-1] != 0 || question[end..] != "\x00\x01\x00\x01" { return false; }
    // Only standard authoritative success for our non-recursive question.
    // Reject truncation, errors, extra questions, authority and glue.
    if packet[..2] != id || packet[2..7] != "\x84\x00\x00\x01\x00" ||
       packet[8..12] != "\x00\x00\x00\x00" { return false; }
    let count = packet[7] as i64;
    var pos = 12+question.len;
    if count < 1 || count > MAX_RECORDS || pos > packet.len ||
       packet[12..pos] != question { return false; }
    var best = pins.len;
    for _ in count {
        if pos+2 <= packet.len && packet[pos..pos+2] == "\xc0\x0c" {
            pos += 2;
        } else if pos+end <= packet.len && packet[pos..pos+end] == question[..end] {
            pos += end;
        } else { return false; }
        // TTL is never used for caching or connection lifetime.
        if pos+14 > packet.len || packet[pos..pos+4] != "\x00\x01\x00\x01" ||
           packet[pos+8..pos+10] != "\x00\x04" { return false; }
        let addr = packet[pos+10..pos+14];
        var offset: i64 = 0;
        while offset < pins.len && pins[offset..offset+4] != addr { offset += 4; }
        if offset == pins.len { return false; }
        best = min(best,offset);
        pos += 14;
    }
    if pos != packet.len || best == pins.len { return false; }
    copy_from(dst,pins[best..best+4]);
    return true;
}
