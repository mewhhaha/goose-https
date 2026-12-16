"""Local TCP fixture shared by the DD worker and the paired benchmark."""
from contextlib import contextmanager
import socket
import ssl
from time import perf_counter_ns

from reference import CODINGS, PARTIAL, negotiation
from test import REQUEST


@contextmanager
def listener():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        sock.settimeout(5)
        yield sock
        # Once the worker exits any second connection would be queued.
        sock.setblocking(False)
        try:
            extra, _ = sock.accept()
        except BlockingIOError:
            return
        extra.close()
        raise AssertionError("unexpected TCP connection or replay")


def context(directory, cert="leaf"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(directory / (cert + ".pem"), directory / "leaf.key")
    return ctx


def closed(peer):
    try:
        assert peer.recv(1) == b""
    except (ConnectionResetError, BrokenPipeError):
        pass


def serve(sock, ctx, response, method="POST", reject=False, stall=None,
          wake=None, exact=True, host="fixture.test", matched=False, coded=False):
    names = []
    ctx.set_servername_callback(lambda conn, name, ctx: names.append(name))
    raw, _ = sock.accept()
    accepted = perf_counter_ns()
    with raw:
        raw.settimeout(6)
        if matched:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            assert raw.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 1
        if stall == "handshake":
            assert raw.recv(1) == b"\x16"
            while raw.recv(4096):
                pass
            return
        with ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as peer:
            try:
                peer.do_handshake()
                secured = perf_counter_ns()
            except ssl.SSLError as exc:
                if not reject or "ALERT" not in str(exc):
                    raise
                assert names == [host]
                return
            assert names == [host]
            if reject:
                closed(peer)
                return
            assert peer.version() == "TLSv1.3" and not peer.session_reused
            if matched:
                assert peer.cipher()[0] == "TLS_AES_256_GCM_SHA384", peer.cipher()
            assert peer.selected_alpn_protocol() == "http/1.1"
            request = bytearray()
            while b"\r\n\r\n" not in request:
                block = peer.recv(4096)
                assert block and len(request) < 65536
                request.extend(block)
            head, body = request.split(b"\r\n\r\n", 1)
            assert head.startswith(method.encode() + b" /check?q=1 HTTP/1.1\r\n")
            assert b"Host: fixture.test:8443" in head and b"X-Test: goose" in head
            if not exact and not matched:
                negotiation(head)
            if method == "POST":
                while len(body) < 3:
                    block = peer.recv(4096)
                    assert block
                    body.extend(block)
                assert body == b"a\x00b"
                if matched:
                    expected = REQUEST.split(b"\r\n\r\n")[0]
                    assert sorted(head.split(b"\r\n")) == sorted(expected.split(b"\r\n")), head
                elif exact:
                    expected = REQUEST.replace(b"identity", CODINGS) if coded else REQUEST
                    assert head + b"\r\n\r\n" + body == expected
            received = perf_counter_ns()
            peer.sendall(response)
            if stall == "cancel":
                wake()
            if stall or response != PARTIAL:
                closed(peer)
            return accepted, secured, received, perf_counter_ns()
