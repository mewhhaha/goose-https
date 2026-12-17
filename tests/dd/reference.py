"""Independent DD oracle. No C object is linked into a Goose artifact."""
from dataclasses import dataclass
import gzip
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

from stage import DD, ROOT, fetch
import stock
import anchors

sys.path.insert(0, str(ROOT / "tests"))
from test import certificates

URL = "https://fixture.test:8443/check?q=1"
CODINGS = b"deflate, gzip, br, zstd"


def negotiation(head):
    values = [line.split(b":", 1)[1].strip() for line in head.split(b"\r\n")
              if line.lower().startswith(b"accept-encoding:")]
    assert values == [CODINGS], values

REDIRECT = (b"HTTP/1.1 302 Found\r\nLocation: https://blocked.test/private\r\n"
            b"Content-Length: 0\r\n\r\n")
FIXED = (b"HTTP/1.1 200 OK\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n"
         b"Content-Length: 3\r\n\r\nx\x00y")
CHUNKED = (b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
PARTIAL = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxy"
COMPRESSED = gzip.compress(b"zipped", mtime=0)
GZIP = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n"
        % len(COMPRESSED)) + COMPRESSED


def build_reference():
    fetch()
    # Publish each complete binary atomically so a live fixture can keep
    # using the previous inode while another run rebuilds the oracle.
    with tempfile.TemporaryDirectory(dir=DD) as tmp:
        for name in ["oracle", "transport"]:
            binary = Path(tmp) / name
            subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", DD,
                            ROOT / f"tests/dd/{name}.c", "-pthread", "-lcurl", "-o", binary],
                           check=True)
            binary.replace(DD / name)


@dataclass
class Result:
    status: int
    authority: bytes
    url_or_error: bytes
    headers: bytes
    body: bytes

    @classmethod
    def parse(cls, raw):
        line, rest = raw.split(b"\n", 1)
        status, *lengths = map(int, line.split())
        fields = []
        for n in lengths:
            assert 0 <= n <= len(rest)
            fields.append(rest[:n])
            rest = rest[n:]
        assert not rest
        return cls(status, *fields)


def oracle(directory, response, *, cert="leaf", roots="ca", host="fixture.test",
           method="POST", reject=False, stall=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(directory / (cert + ".pem"), directory / "leaf.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        route = f"::127.0.0.1:{listener.getsockname()[1]}"
        cmd = [DD / "oracle", URL.replace("fixture.test", host), route,
               directory / (roots + ".pem"), "500" if stall == "timeout" else "5000",
               str(int(stall == "cancel")), method]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                raw, _ = listener.accept()
                raw.settimeout(5)
                with ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as peer:
                    try:
                        peer.do_handshake()
                    except ssl.SSLError:
                        if not reject:
                            raise
                    else:
                        # Some clients reject the hostname after completing TLS.
                        req = bytearray()
                        while b"\r\n\r\n" not in req:
                            try:
                                block = peer.recv(4096)
                            except (ConnectionResetError, BrokenPipeError):
                                if not reject:
                                    raise
                                break
                            if not block:
                                break
                            req.extend(block)
                        if reject:
                            assert not req
                        else:
                            head, body = req.split(b"\r\n\r\n", 1)
                            negotiation(head)
                            assert head.startswith(method.encode() + b" /check?q=1 HTTP/1.1\r\n")
                            assert b"Host: fixture.test:8443" in head and b"X-Test: goose" in head
                            if method == "POST":
                                while len(body) < 3:
                                    block = peer.recv(4096)
                                    assert block
                                    body.extend(block)
                                assert body == b"a\x00b"
                            peer.sendall(response)
                            if stall:
                                if stall == "cancel":
                                    proc.stdin.write(b"x")
                                    proc.stdin.flush()
                                # An interrupted transfer may close without a
                                # TLS close notification. The adapter's own
                                # error class is checked below in either case.
                                try:
                                    assert peer.recv(1) == b""
                                except (ConnectionResetError, BrokenPipeError):
                                    pass
                    if response == PARTIAL and not stall and not reject:
                        peer.shutdown(socket.SHUT_WR)
                stdout, _ = proc.communicate(timeout=6)
                assert proc.returncode == 0
                result = Result.parse(stdout)
                assert result.authority == (host + ":8443").encode()
                return result
            finally:
                if proc.poll() is None:
                    proc.kill()


def certificate_rejected(result, cert):
    # DD can surface CURLE_SSL_CONNECT_ERROR for the corrupt signature.
    # certificates() separately requires OpenSSL path error 7 for this case.
    generic = cert == "bad_sig" and result.url_or_error == b"SSL connect error"
    assert result.status == -1 and (generic or b"certificate" in result.url_or_error.lower()), result


def installed_reference(directory, distro=b""):
    anchors.generate(directory)
    for case, data, cert, accept in anchors.cases(directory, distro):
        (directory / "installed.pem").write_bytes(data)
        result = oracle(directory, FIXED, cert=cert, roots="installed", reject=not accept)
        if accept:
            assert result.status == 200 and result.body == b"x\x00y", (case, result)
        else:
            assert result.status == -1 and b"certificate" in result.url_or_error.lower(), (case, result)
        print("ok DD/libcurl CA set", case, result.status)
        yield data, cert, accept, result


def check_reference(directory):
    data = b"response from DD\0" * 2000
    for coding, encoded in [(b"br", stock.brotli(data)), (b"zstd", stock.zstd(data)),
                            (b"gzip, br", stock.brotli(gzip.compress(data, mtime=0)))]:
        response = (b"HTTP/1.1 200 OK\r\nContent-Encoding: " + coding +
                    b"\r\nContent-Length: %d\r\n\r\n" % len(encoded) + encoded)
        result = oracle(directory, response)
        assert result.status == 200 and result.body == data, result.url_or_error
        print("ok DD/libcurl advertised", CODINGS.decode(), "decoded", coding.decode())
    for name, response, code, body in [
        ("binary", FIXED, 200, b"x\x00y"), ("chunked", CHUNKED, 200, b"ok"),
        ("redirect", REDIRECT, 302, b""), ("gzip", GZIP, 200, b"zipped"),
    ]:
        result = oracle(directory, response)
        assert result.status == code and result.body == body, result
        assert result.url_or_error == URL.encode() and result.headers in response, result
        print("ok DD/libcurl", name)
    for name, opts, error in [
        ("expired", dict(cert="expired", reject=True), b"certificate"),
        ("wrong host", dict(host="other.test", reject=True), b"certificate"),
        ("unrelated CA", dict(roots="unrelated", reject=True), b"certificate"),
        ("cancel", dict(stall="cancel"), b"aborted"),
        ("timeout", dict(stall="timeout"), b"timeout"),
        ("early EOF", {}, b"receiving data"),
    ]:
        result = oracle(directory, PARTIAL, **opts)
        assert result.status == -1 and error in result.url_or_error.lower(), result
        print("ok DD/libcurl", name, result.url_or_error.decode())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require Python assertions")
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        check_reference(directory)
        list(installed_reference(directory))
