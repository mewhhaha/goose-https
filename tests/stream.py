"""Prove delivery before completion, then check every streamed octet."""
import select
import socket
import ssl
import subprocess


def run_stream(binary, directory, mode, expected):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(directory / "leaf.pem", directory / "leaf.key")
    server, client = socket.socketpair()
    server.settimeout(15)
    command = [binary, "--allow-files", directory, "--", directory / "ca.der", mode]
    with server, client, subprocess.Popen(command, stdin=client, stdout=client,
                                          stderr=subprocess.PIPE, bufsize=0) as process:
        client.close()
        try:
            with ctx.wrap_socket(server, server_side=True) as peer:
                count = 65539 if mode == "large" else 3
                request = (b"POST /stream HTTP/1.1\r\nHost: fixture.test:8443\r\nConnection: close\r\n"
                           b"Accept-Encoding: identity\r\nContent-Length: %d\r\n\r\n" % count)
                if mode not in ("overrun", "early"):
                    request += (bytes(range(256)) * 257)[:count]
                actual = bytearray()
                while len(actual) < len(request):
                    block = peer.recv(16384)
                    assert block
                    actual.extend(block)
                assert actual == request
                if mode == "early":
                    peer.sendall(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
                elif mode != "overrun":
                    if mode == "large":
                        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\n\r\n" +
                                     bytes(range(256)) * 64)
                    else:
                        peer.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                     b"3\r\n\x00\x01\x02\r\n")
                    # The next bytes are withheld until the sink sees a batch.
                    assert select.select([process.stderr], [], [], 5)[0], "no streaming delivery"
                    assert process.stderr.readline() == b"first\n"
                    if mode == "large":
                        block = bytes(range(256)) * 64
                        for _ in range(511):
                            peer.sendall(block)
                        peer.sendall(b"\x00")
                    elif mode == "chunked":
                        peer.sendall(b"3\r\n\x03\x04\x05\r\n0\r\n\r\n")
                    elif mode == "limit":
                        peer.sendall(b"4\r\n")
                if mode != "cancel":
                    assert peer.recv(1) == b""
            _, report = process.communicate(timeout=5)
            assert process.returncode == 0 and report == expected, (mode, report)
        finally:
            if process.poll() is None:
                process.kill()
    print("ok streaming", mode, flush=True)


def check_stream(binary, directory):
    for mode, expected in [
        ("chunked", b"3 6\n"), ("limit", b"-4 3\n"), ("cancel", b"-6 3\n"),
        ("undrained", b"-7 3\n"), ("overrun", b"-7 0\n"), ("early", b"3 0\n"),
        ("large", b"3 8388609\n"),
    ]:
        run_stream(binary, directory, mode, expected)
