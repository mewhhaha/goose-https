"""Independent wire fixtures for the single-authority A resolver."""
import ipaddress
import struct

OWNER = b"\xc0\x0c"
LOCAL = "127.0.0.1"


def record(address=LOCAL, *, owner=OWNER, kind=1, family=1, ttl=60):
    raw = ipaddress.ip_address(address).packed
    return owner+struct.pack("!HHIH",kind,family,ttl,len(raw))+raw


def response(question, records, *, flags=0x8400, suffix=b""):
    message = (question[:2]+struct.pack("!5H",flags,1,len(records),0,0)+
               question[12:]+b"".join(records)+suffix)
    return struct.pack("!H",len(message))+message


def send(js, records, **kw):
    conn, question = js.question()
    with conn:
        frame = response(question,records,**kw)
        conn.sendall(frame[:1])
        conn.sendall(frame[1:13])
        conn.sendall(frame[13:])


def rejected():
    for ip in ("0.0.0.0","10.0.0.1","100.64.0.1","127.0.0.2","169.254.169.254",
               "172.16.0.1","192.168.1.1","192.0.2.1","224.0.0.1","255.255.255.255"):
        yield [record(ip)], {}
    for extra in (record("192.0.2.1"),record("::1",kind=28),record(kind=5),
                  record(family=3),record(owner=b"\xc0\x1e"),record(owner=b"\xc0\xff"),
                  record(owner=b"\x07fixture\x04else\x00")):
        yield [record(),extra], {}
        yield [extra,record()], {}
    for flags in (0x0400,0x8000,0x8600,0x8403,0x8402,0x8481):
        yield [record()], dict(flags=flags)
    yield [], {}
    yield [record()]*9, {}
    yield [record()], dict(suffix=b"\0")
    yield [record()[:-1]], {}


def cases(js,root):
    from reference import FIXED
    seq = 29
    for records,kw in rejected():
        js.fetch(seq)
        send(js,records,**kw)
        js.expect(seq,error="address policy rejected")
        seq += 1
    for length in (0,11,513,65535):
        js.fetch(seq)
        conn, _ = js.question()
        with conn:
            conn.sendall(struct.pack("!H",length))
            # No body. Reject before allocation or waiting for a timeout.
            js.expect(seq,error="address policy rejected")
        seq += 1
    js.stats(seq)
    denied = seq-29
    # Re-resolve on every request. A previous success is never authority
    # for an unpinned answer, and a rejected answer never poisons the next.
    for records in ([record(owner=b"\x07fixture\x04test\0",ttl=86400)],
                    [record(),record("192.0.2.2")], [record()]*8):
        js.fetch(seq)
        send(js,records)
        if len(records) == 2:
            js.expect(seq,error="address policy rejected")
        else:
            with js.accept_post(root) as peer:
                peer.sendall(FIXED)
                js.expect(seq,body=b"x\0y",length="3")
        seq += 1
    js.stats(seq)
    print("DD DNS denied",denied+1,"invalid or unpinned replies, literal owner, positive TTL and eight pinned answers",flush=True)
    return seq
