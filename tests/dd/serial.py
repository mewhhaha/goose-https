"""Exercise one opt-in serial DD caller through the pinned transfer_one."""
import argparse
import base64
import gzip
import zlib
from datetime import datetime, timezone
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

import coding
import stock
from bench import read_exact, resources
from compare import expected_worker, payload
from distro import package
from native import build
from peer import closed, context, listener, serve
from persistent import connect, request
from reference import FIXED, PARTIAL, URL, build_reference, certificates, oracle


def check(binary, directory):
    trust = directory / "trust"
    trust.mkdir()
    file = trust / "ca-certificates.crt"
    ca = package()[2] + (directory / "ca.pem").read_bytes()
    expected = expected_worker(oracle(directory, FIXED))
    tls_error = {"error": "TLS verification or handshake failed"}

    def publish(data):
        pending = file.with_suffix(".new")
        pending.write_bytes(data)
        pending.replace(file)

    publish(ca)
    channel, child = socket.socketpair()
    cancel, signal = socket.socketpair()
    with listener() as sock, channel, child, cancel, signal:
        command = [binary, "--allow-files", trust, "--", trust,
                   "fixture.test:8443\nother.test:8443\n", "-", str(sock.getsockname()[1]),
                   "1500", str(cancel.fileno()), "goose-installed"]
        with subprocess.Popen(command, stdin=child, stdout=child, stderr=subprocess.PIPE,
                              pass_fds=(cancel.fileno(),)) as proc:
            child.close()
            channel.settimeout(6)

            def send(host="fixture.test"):
                data = payload(URL.replace("fixture.test", host)).encode()
                channel.sendall(struct.pack("<I", len(data)) + data)

            def receive():
                size, = struct.unpack("<I", read_exact(channel, 4))
                assert 0 < size < 65536
                result = json.loads(read_exact(channel, size))
                assert not select.select([sock], [], [], 0)[0], "extra connect or replay"
                return result

            def success(peer=None, cert="leaf"):
                send()
                if peer is None:
                    peer = connect(sock, context(directory, cert))
                request(peer)
                peer.sendall(FIXED)
                assert receive() == expected
                return peer

            def ended(peer):
                closed(peer)
                peer.close()
                assert resources(proc.pid)[0] == 5

            try:
                first = success()
                success(first)
                # Alternate a longer, distinctly marked result with shorter
                # replies on one authenticated lease. Require exact DD bytes
                # plus the original host and post body on every request.
                large = (b"HTTP/1.1 200 OK\r\nX-Previous: " + b"h"*4096
                         + b"\r\nContent-Length: 8192\r\n\r\n" + bytes(range(256))*32)
                empty = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                for packet in (large, empty, FIXED):
                    reference = expected_worker(oracle(directory, packet))
                    send()
                    request(first)
                    first.sendall(packet)
                    assert receive() == reference
                print("ok serial long, empty and binary replies have disjoint headers and bodies")
                # An unsolicited but supported coding must be scoped to
                # this response. Transforms retire the lease before identity.
                for name, compress in ((b"gzip", gzip.compress), (b"br", stock.brotli),
                                       (b"deflate", zlib.compress), (b"zstd", stock.zstd)):
                    data = name + b"\x00" + bytes(range(256))*8
                    send()
                    request(first)
                    first.sendall(b"HTTP/1.1 103 Early Hints\r\nX-Hint: y\r\n\r\n")
                    response = coding.chunks(compress(data), name)
                    cut = response.index(b"\r\n\r\n") + 3
                    first.sendall(response[:cut])
                    first.sendall(response[cut:])
                    answer = receive()
                    assert answer["status"] == 200 and answer["url"] == URL
                    assert base64.b64decode(answer["body_b64"], validate=True) == data
                    assert answer["headers"] == [["Transfer-Encoding", "chunked"], ["X-Body", "yes"]]
                    ended(first)
                    first = success()
                print("ok serial 103 and split headers, four codecs, interleaved identity")
                send("blocked.test")
                assert receive() == {"error": "destination not allowed by egress_allow_hosts"}
                ended(first)

                old = success()
                send("other.test")
                serve(sock, context(directory), FIXED, reject=True, host="other.test")
                assert receive() == tls_error
                ended(old)

                old = success()
                publish(package()[2])
                send()
                serve(sock, context(directory), FIXED, reject=True)
                assert receive() == tls_error
                ended(old)
                publish(ca)
                old = success()
                # Equal size, invalid first page while the existing
                # connection could otherwise serve the next request.
                publish(b"!" + ca[1:])
                send()
                assert receive() == {"error": "missing trust roots"}
                ended(old)
                publish(ca)
                old = success()
                # Preserve length and all but the last page of the file.
                publish(ca[:-1] + b"!")
                send()
                assert receive() == {"error": "missing trust roots"}
                ended(old)
                publish(ca)
                old = success()
                publish(ca + b"invalid")
                send()
                assert receive() == {"error": "missing trust roots"}
                ended(old)
                publish(ca)
                print("ok serial DD policy, authority isolation, removed and malformed trust, no replay")

                # Shorten only the intermediate lifetime. The same leaf
                # still verifies under the original intermediate afterwards.
                expiry = int(time.time()) + 5
                end = datetime.fromtimestamp(expiry, timezone.utc).strftime("%y%m%d%H%M%SZ")
                subprocess.run(["openssl", "ca", "-batch", "-config", "ca.cnf",
                                "-in", "issuer.csr", "-extensions", "issuing_ca",
                                "-enddate", end, "-notext", "-out", "short.pem"],
                               cwd=directory, capture_output=True, check=True)
                (directory / "short-chain.pem").write_bytes((directory / "issued.pem").read_bytes()
                                                            + (directory / "short.pem").read_bytes())
                assert oracle(directory, FIXED, cert="short-chain").status == 200
                chain = success(cert="short-chain")
                success(chain)
                time.sleep(max(0, expiry + 1.1 - time.time()))
                send()
                serve(sock, context(directory, "short-chain"), FIXED, reject=True)
                assert receive() == tls_error
                ended(chain)
                verify = subprocess.run(["openssl", "verify", "-CAfile", "ca.pem",
                                         "-untrusted", "short.pem", "issued.pem"],
                                        cwd=directory, capture_output=True)
                assert verify.returncode == 2 and b"error 10 at 1 depth" in verify.stderr, verify
                assert oracle(directory, FIXED, cert="short-chain", reject=True).status == -1
                assert oracle(directory, FIXED, cert="chain").status == 200
                print("ok reused verified chain retired at issuer expiry before the 10s cutoff")
                for kind in ("cancel", "timeout", "short", "conflict", "close"):
                    peer = success()
                    send()
                    request(peer)
                    if kind in ("cancel", "timeout", "short"):
                        peer.sendall(PARTIAL)
                        if kind == "cancel":
                            signal.sendall(b"x")
                        if kind == "short":
                            peer.close()
                        result = receive()
                        if kind == "cancel":
                            assert cancel.recv(1) == b"x"
                            assert result == {"error": "cancelled"}
                        elif kind == "timeout":
                            assert result == {"error": "timeout"}
                        else:
                            assert result == {"error": "incomplete response"}, result
                            continue
                    elif kind == "conflict":
                        peer.sendall(FIXED.replace(b"Content-Length: 3", b"Content-Length: 3\r\nContent-Length: 4"))
                        assert receive() == {"error": "invalid or unsupported exchange"}
                    else:
                        peer.sendall(FIXED.replace(b"OK\r\n", b"OK\r\nConnection: close\r\n"))
                        assert receive()["body_b64"] == expected["body_b64"]
                    ended(peer)
                print("ok serial DD intermediate, cancellation, timeout, EOF, framing and explicit close")

                # Outstanding data between requests cannot supply the next
                # result. Wait for a peer TLS shutdown before dispatch.
                old = success()
                old.sendall(FIXED)
                old.shutdown(socket.SHUT_WR)
                replacement = success()
                old.close()
                time.sleep(10.05)
                fresh = success()
                closed(replacement)
                replacement.close()
                print("ok unsolicited data retired, monotonic lease age, clock and expiry predicates")

                # A fixed lease cannot carry a 65th request.
                peer = fresh
                for _ in range(63):
                    success(peer)
                send()
                next_peer = connect(sock, context(directory))
                closed(peer)
                peer.close()
                request(next_peer)
                next_peer.sendall(FIXED)
                assert receive() == expected
                channel.shutdown(socket.SHUT_WR)
                closed(next_peer)
                next_peer.close()
                assert not channel.recv(1) and proc.wait(timeout=5) == 0
                assert not proc.stderr.read()
                print("ok 64-request lease, guaranteed new handshake, clean shutdown")
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    parser.add_argument("--public-verify", action="store_true", help="evaluate the P-256 0.9.5 public verifier")
    options = parser.parse_args()
    binary = build(options.profile, "dd_serial", public_verify=options.public_verify)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        check(binary, directory)
