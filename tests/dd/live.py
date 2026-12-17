"""D12. A bounded loopback TLS origin backed by the running DD Scriptw producer."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import gzip
from hashlib import sha256
import http.client
import select
import socket
import struct
import time

from coding import corrupt, fixed
from managed import connect, context, retired
from reference import CODINGS, GZIP
from slots import read
from test import REQUEST
from wire import LIMIT, records


def open_tls(stack, ev, server, root, data, slow=False, pause=False):
    downstream = stack.enter_context(ev.request(server.port, "relay-coded", body=data, slow=slow))
    peer = stack.enter_context(connect(server.sock, context(root)))
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
    if pause:
        time.sleep(.10)
    head = REQUEST.split(b"Content-Length:")[0].replace(b"Connection: close\r\n", b"")
    expected = head.replace(b"identity", CODINGS) + b"Content-Length: %d\r\n\r\n" % len(data)
    assert read(peer, len(expected)) == expected
    body = read(peer, len(data))
    assert body == data
    return downstream, peer, body


def start(stack, ev, server, root, route, mode, slow=False):
    data = ev.BLOCK if route == "bulk" else b"a\0b"
    downstream, peer, body = open_tls(stack, ev, server, root, data, slow)
    # Only the fixture selects the producer route and one offered coding.
    # This adapter never forwards arbitrary headers, destinations or paths.
    origin = stack.enter_context(ev.request(server.port, route, mode,
                                            body if route == "bulk" else b"", slow=slow))
    return downstream, peer, origin


def forward(origin, peer, item):
    # A single buffer, no application read-ahead while a write is pending.
    digest = sha256()
    size = 0
    while block := origin.recv(8192):
        size += len(block)
        assert size <= LIMIT
        digest.update(block)
        peer.sendall(block)
    assert digest.hexdigest() == item["wire_sha256"], item["file"]
    if item["complete"]:
        retired(peer)
    else:
        peer.close()


def truncated(reply):
    try:
        reply.read()
    except http.client.IncompleteRead as exc:
        return exc.partial
    raise AssertionError("accepted an incomplete stream")


def success(ev, downstream):
    reply = ev.response(downstream)
    assert reply.chunked and not reply.getheader("Content-Encoding") and not reply.getheader("Content-Length")
    return reply


def complete(ev, server, root):
    count = 0
    with ThreadPoolExecutor(1) as pool:
        for item in records():
            route, mode = item["route"], item["coding"]
            slow = route == "bulk"
            with ExitStack() as stack:
                downstream, peer, origin = start(stack, ev, server, root, route, mode, slow)
                job = pool.submit(forward, origin, peer, item)
                with success(ev, downstream) as reply:
                    if slow:
                        assert reply.read(1) == ev.BLOCK[:1]
                        time.sleep(.10)
                        body = ev.BLOCK[:1] + reply.read()
                    elif item["complete"]:
                        body = reply.read()
                    else:
                        body = truncated(reply)
                job.result(timeout=6)
                assert sha256(body).hexdigest() == item["decoded_sha256"], (item["file"], len(body))
                count += 1
                assert not select.select([server.sock], [], [], 0)[0]
            print("ok live", item["file"], len(body), flush=True)
    assert count == 15


def prefix(stack, ev, server, root, mode):
    downstream, peer, origin = start(stack, ev, server, root, "bulk", mode, slow=True)
    # Withhold the rest of the first frame. A buffering receiver cannot
    # satisfy this read and the upstream window stays shut during the pause.
    peer.sendall(read(origin, 16384))
    reply = stack.enter_context(success(ev, downstream))
    assert reply.read(1) == ev.BLOCK[:1]
    return downstream, reply, peer, origin


def reset(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def cancellation(ev, server, root):
    with ExitStack() as stack:
        pending = [prefix(stack, ev, server, root, mode) for mode in ("gzip", "deflate")]
        time.sleep(.12)
        for downstream, reply, _, _ in pending:
            reply.close()
            reset(downstream)
        for _, _, peer, origin in pending:
            retired(peer)
            reset(origin)
    assert ev.read(server.port, "ok") == b"second-version"
    with ExitStack() as stack:
        _, reply, peer, origin = prefix(stack, ev, server, root, "gzip")
        reset(origin)
        reset(peer)
        partial = truncated(reply)
        assert len(partial) < 16384 and partial == ev.BLOCK[1:len(partial)+1]
    assert not select.select([server.sock], [], [], 0)[0]
    print("ok simultaneous downstream cancellation, upstream reset and continued service", flush=True)


def invalid(ev, server, root):
    for mode in (b"gzip, br", b"unknown", b"gzip\r\nContent-Encoding: gzip"):
        with ExitStack() as stack:
            sock, peer, _ = open_tls(stack, ev, server, root, b"a\0b")
            peer.sendall(fixed(gzip.compress(b"stop", mtime=0), mode))
            with ev.response(sock, 500) as reply:
                assert b"upstream failed" in reply.read()
            retired(peer)
    # Enough expansion in one TLS input to yield repeatedly. A late
    # checksum error must never turn provisional chunks into a success.
    wire = gzip.compress(b"x"*262144, mtime=0)
    with ExitStack() as stack:
        sock, peer, _ = open_tls(stack, ev, server, root, b"a\0b")
        peer.sendall(fixed(corrupt(wire, -8)))
        with success(ev, sock) as reply:
            partial = truncated(reply)
            assert 32768 <= len(partial) < 262144 and partial == b"x"*len(partial)
        retired(peer)
    # Crossing the decoded limit after many credit returns must still
    # fail. Prove the same source at the exact limit can finish in time.
    limit = 8388608
    for n in (limit, limit+1):
        with ExitStack() as stack:
            sock, peer, _ = open_tls(stack, ev, server, root, b"a\0b")
            peer.sendall(fixed(gzip.compress(bytes(n), mtime=0)))
            with success(ev, sock) as reply:
                if n == limit:
                    assert reply.read() == bytes(limit)
                else:
                    assert limit-32768 <= len(truncated(reply)) <= limit
            retired(peer)
    print("ok coded rejection, late checksum failure, exact and excessive decoded size", flush=True)


def remaining(origin):
    n = 0
    try:
        while block := origin.recv(8192):
            n += len(block)
            assert n <= LIMIT
    except ConnectionResetError:
        pass
    return n


def version(ev, server, root, expected):
    with ExitStack() as stack:
        downstream, peer, origin = start(stack, ev, server, root, "ok", "identity")
        # The small non-streaming fallback uses a fixed-length response.
        while block := origin.recv(8192):
            peer.sendall(block)
        with success(ev, downstream) as reply:
            assert reply.read() == expected
        retired(peer)
    print("ok live generation", expected, flush=True)


def uploads(ev, server, root):
    # Set this on the listener before the handshake so the advertised
    # receive window is small even for the first application record.
    server.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    data = ev.BLOCK + ev.BLOCK[:8192]
    ev.read(server.port, "relay-coded", 400, body=data+b"!")
    assert not select.select([server.sock], [], [], 0)[0]
    with ExitStack() as stack:
        downstream, peer, _ = open_tls(stack, ev, server, root, data, pause=True)
        peer.sendall(GZIP)
        with success(ev, downstream) as reply:
            assert reply.read() == b"zipped"
        retired(peer)
    with ev.request(server.port, "relay-coded", body=data) as downstream:
        with connect(server.sock, context(root)) as peer:
            # Do not read application data. Reset while the worker is
            # waiting for writability. Its terminal packet must confirm
            # both a positive short write and outstanding unsent bytes.
            time.sleep(.10)
            # DD picks the first free slot. No other transfer is active.
            cancelled = server.cancellations[0]
            assert not select.select([cancelled], [], [], 0)[0]
            reset(downstream)
            assert select.select([cancelled], [], [], 2)[0]
            assert remaining(peer) < len(data)
    assert not select.select([server.sock], [], [], 0)[0]
    print("ok 40 KiB paused upload, oversized request denied and blocked POST cancelled", flush=True)
