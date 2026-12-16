"""Run direct Wasm against a local, independently implemented TLS server."""
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
if not shutil.which("goosew"):
    raise SystemExit("Install goosew with its bundled web host and add bin/ to PATH")
if not __debug__:
    raise SystemExit("Tests require Python assertions")
GOOSEW = Path(shutil.which("goosew")).resolve()
HOST = GOOSEW.parents[1] / "host/web/index.js"
NODE = ["node", ROOT / "tests/run.mjs", HOST]
REQUEST = (b"POST /check?q=1 HTTP/1.1\r\nHost: fixture.test:8443\r\n"
           b"Connection: close\r\nAccept-Encoding: identity\r\n"
           b"X-Test: goose\r\nContent-Length: 3\r\n\r\na\x00b")


def compile_test(name):
    src = name + ".goose"
    shutil.copyfile(ROOT / "tests" / src, BUILD / src)
    subprocess.run([GOOSEW, src, "--target", "wasm-direct", "-O2",
                    "-o", name + ".wasm"], cwd=BUILD, check=True)


def certificates(directory):
    def openssl(*args):
        cmd = ["openssl", *args]
        result = subprocess.run(cmd, cwd=directory, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(f"{cmd} failed: {result.stderr}")

    for name in ("ca", "unrelated"):
        openssl("req", "-new", "-x509", "-nodes", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "2",
                "-subj", "/CN=" + name, "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", name + ".pem", "-keyout", name + ".key")
        openssl("x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    openssl("req", "-new", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=fixture.test",
            "-out", "leaf.csr", "-keyout", "leaf.key")
    # Explicit validity times via "ca" also work with OpenSSL 3.0.
    (directory / "index").touch()
    (directory / "serial").write_text("01\n")
    (directory / "ca.cnf").write_text(
        "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\nserial=serial\n"
        "new_certs_dir=.\ncertificate=ca.pem\nprivate_key=ca.key\ndefault_md=sha256\n"
        "unique_subject=no\npolicy=policy\nx509_extensions=leaf\n[policy]\ncommonName=supplied\n"
        "[leaf]\nsubjectAltName=DNS:fixture.test\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    expired = ["-startdate", "200101000000Z", "-enddate", "200102000000Z"]
    for name, dates in [("leaf", ["-days", "1"]), ("expired", expired)]:
        openssl("ca", "-batch", "-config", "ca.cnf", "-in", "leaf.csr",
                *dates, "-notext", "-out", name + ".pem")


def exchange(directory, name, response, expected, *, host="fixture.test",
             roots="ca", cert="leaf", reject=False, truncate=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    names = []
    ctx.set_servername_callback(lambda sock, sni, context: names.append(sni))
    ctx.load_cert_chain(directory / (cert + ".pem"), directory / "leaf.key")
    server, client = socket.socketpair()
    server.settimeout(10)
    with server, client, subprocess.Popen(
        [*NODE, BUILD / "client.wasm", str(client.fileno()), directory / (roots + ".der"), host],
        stdout=subprocess.PIPE, pass_fds=(client.fileno(),),
    ) as proc:
        client.close()
        try:
            with ctx.wrap_socket(server, server_side=True, do_handshake_on_connect=False,
                                 suppress_ragged_eofs=False) as peer:
                try:
                    peer.do_handshake()
                except ssl.SSLError as exc:
                    if not reject or "ALERT" not in str(exc):
                        raise
                else:
                    assert not reject, "client accepted invalid server"
                    assert peer.selected_alpn_protocol() == "http/1.1"
                    assert peer.version() == "TLSv1.3"
                    request = bytearray()
                    while len(request) < len(REQUEST):
                        block = peer.recv(4096)
                        assert block, "premature EOF"
                        request.extend(block)
                    assert request == REQUEST, request
                    for part in response:
                        peer.sendall(part)
                    if truncate:
                        peer.shutdown(socket.SHUT_WR)
                    else:
                        assert peer.recv(1) == b""
            result, _ = proc.communicate(timeout=10)
            assert proc.returncode == 0
            assert names == [host], names
            assert result == expected, (name, result, expected)
        finally:
            if proc.poll() is None:
                proc.kill()
    print("ok", name)


def main():
    subprocess.run([sys.executable, "-B", ROOT / "scripts/prepare.py"], check=True)
    compile_test("protocol")
    subprocess.run([*NODE, BUILD / "protocol.wasm"], timeout=10, check=True)
    compile_test("client")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        cancelled = subprocess.check_output(
            [*NODE, BUILD / "client.wasm", "-1", directory / "ca.der", "cancel.test"], timeout=10)
        assert cancelled == b"ok cancelled before first write\n", cancelled
        print(cancelled.decode().strip())
        fields = b"Set-Cookie: a\r\nSet-Cookie: b\r\nContent-Length: 3\r\n"
        exchange(directory, "verified POST", [b"HTTP/1.1 200 OK\r", b"\n" + fields + b"\r\nx", b"\x00y"],
                 b"3\n0\n200\n" + fields + b"\r\nx\x00y")
        exchange(directory, "chunked with interim response",
                 [b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                  b"2\r\nok\r\n0\r\n\r\n"],
                 b"3\n0\n200\nTransfer-Encoding: chunked\r\n\r\nok")
        exchange(directory, "ambiguous framing",
                 [b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"],
                 b"-4\n0\n")
        exchange(directory, "premature EOF", [b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxy"],
                 b"-5\n0\n", truncate=True)
        exchange(directory, "hostname mismatch", [], b"-3\n11\n", host="other.test", reject=True)
        exchange(directory, "untrusted issuer", [], b"-3\n6\n", roots="unrelated", reject=True)
        exchange(directory, "expired leaf", [], b"-3\n4\n", cert="expired", reject=True)


if __name__ == "__main__":
    main()
