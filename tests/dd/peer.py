"""Local TCP fixture shared by the DD worker and the paired benchmark."""
from contextlib import contextmanager
import socket
import ssl

from reference import PARTIAL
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
          wake=None, exact=True, host="fixture.test"):
    names = []
    ctx.set_servername_callback(lambda conn, name, ctx: names.append(name))
    raw, _ = sock.accept()
    with raw:
        raw.settimeout(6)
        if stall == "handshake":
            assert raw.recv(1) == b"\x16"
            while raw.recv(4096):
                pass
            return
        with ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as peer:
            try:
                peer.do_handshake()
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
            assert peer.selected_alpn_protocol() == "http/1.1"
            request = bytearray()
            while b"\r\n\r\n" not in request:
                block = peer.recv(4096)
                assert block and len(request) < 65536
                request.extend(block)
            head, body = request.split(b"\r\n\r\n", 1)
            assert head.startswith(method.encode() + b" /check?q=1 HTTP/1.1\r\n")
            assert b"Host: fixture.test:8443" in head and b"X-Test: goose" in head
            if method == "POST":
                while len(body) < 3:
                    block = peer.recv(4096)
                    assert block
                    body.extend(block)
                assert body == b"a\x00b"
                if exact:
                    assert head + b"\r\n\r\n" + body == REQUEST
            peer.sendall(response)
            if stall == "cancel":
                wake()
            if stall or response != PARTIAL:
                closed(peer)
