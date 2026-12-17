import std;
import resolver;

fn check_ipv6() {
    var q: u8[>..] = [];
    assert(!resolver::question("Web.test","xy",q,15));
    assert(resolver::question("Web.test","xy",q,resolver::AAAA));
    assert(q[q.len-4..] == "\x00\x1c\x00\x01");
    var reply: u8[>..] = [];
    reply.append("xy\x81\x80\x00\x01\x00\x03\x00\x00\x00\x00");
    reply.append(q[12..]);
    // An A RR must never be treated as part of a 16-byte address.
    reply.append("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x01\x02\x03\x04");
    reply.append("\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x06\x03cdn\xc0\x10");
    reply.append("\xc0\x36\x00\x1c\x00\x01\x00\x00\x00\x05\x00\x10");
    let ip = "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
    reply.append(ip);
    var out: u8[>..] = [];
    assert(resolver::addresses(reply[..],q[..],out) && out[..] == ip);
    out.clear();
    reply[71] = 4;
    assert(!resolver::addresses(reply[..60+16],q[..],out) && out.len == 0);
    reply[71] = 16;
    q[q.len-3] = 1;
    assert(!resolver::addresses(reply[..],q[..],out) && out.len == 0);
}

fn main() {
    check_ipv6();
    var q: u8[>..] = [];
    assert(resolver::question("Web.test","xy",q));
    assert(q[..] == "xy\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03web\x04test\x00\x00\x01\x00\x01");
    var packet: u8[>..] = [];
    packet.append("xy\x81\x80\x00\x01\x00\x02\x00\x00\x00\x01");
    packet.append(q[12..]);
    packet.append("\x03cdn\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x01\x02\x03\x04");
    packet.append("\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x02\xc0\x1a");
    packet.append("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x7f\x00\x00\x01");
    var out: u8[>..] = [];
    for n in packet.len { assert(!resolver::addresses(packet[..n],q[..],out)); }
    assert(resolver::addresses(packet[..],q[..],out) && out[..] == "\x01\x02\x03\x04");
    out.clear();
    for pos in [0,2,3,5,7,9,11,13,31,41,47,59] {
        let old = packet[pos];
        packet[pos] ^= if pos == 2 { 2 } else { 1 };
        assert(!resolver::addresses(packet[..],q[..],out) && out.len == 0);
        packet[pos] = old;
    }
    packet[59] = 12;
    assert(!resolver::addresses(packet[..],q[..],out));
    packet[59] = 58;
    assert(!resolver::addresses(packet[..],q[..],out));
}
