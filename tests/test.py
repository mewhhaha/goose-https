"""Run direct Wasm against a local, independently implemented TLS server."""
import argparse
import hashlib
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from time import perf_counter
from stream import check_stream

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


def compile_test(name, target, profile, source_dir=ROOT / "tests", *, reachable=False):
    fixture = "fixture_aot.goose" if target == "aot" else "fixture_node.goose"
    shutil.copyfile(ROOT / "tests" / fixture, BUILD / "fixture.goose")
    src = name + ".goose"
    shutil.copyfile(source_dir / src, BUILD / src)
    binary = BUILD / f"{name}-{target}-{profile}"
    module = binary.with_suffix(".wasm")
    flags = ["--target", "wasm-direct", "--no-daemon", "--wasm-max-pages", "65535"]
    if reachable:
        flags.append("--reachable-program")
    if target != "wasm32":
        flags += ["--wasm-memory64", "--wasm-fixed-regions"]
    flags.append("-O0" if profile == "fast" else "-O2")
    begin = perf_counter()
    subprocess.run([GOOSEW, src, *flags, "-o", module], cwd=BUILD, check=True)
    mid = perf_counter()
    print(f"{name} {target} {profile} goosew {mid-begin:.3f}s {module.stat().st_size} bytes", flush=True)
    if target != "aot":
        return [*NODE, module]
    aot_flags = ["--baseline"] if profile == "fast" else []
    subprocess.run(["wtime-aot", module, "--backend", "x64", *aot_flags, "-o", binary], check=True)
    print(f"wtime-aot {perf_counter()-mid:.3f}s {binary.stat().st_size} bytes", flush=True)
    return [binary]


def certificates(directory):
    def openssl(*args):
        cmd = ["openssl", *args]
        result = subprocess.run(cmd, cwd=directory, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(f"{cmd} failed: {result.stderr}")

    for name in ("ca", "unrelated"):
        openssl("req", "-new", "-x509", "-nodes", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "2",
                "-subj", "/CN=" + name, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "subjectKeyIdentifier=hash",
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
        "authorityKeyIdentifier=keyid:always\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    with (directory / "ca.cnf").open("a") as config:
        config.write("[issuing_ca]\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
                     "keyUsage=critical,keyCertSign,cRLSign\n")
        for name, usage, extended in (("wrong_eku", "digitalSignature", "clientAuth"),
                                      ("no_sign", "keyAgreement", "serverAuth")):
            config.write(f"[{name}]\nsubjectAltName=DNS:fixture.test\n"
                         f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,{usage}\n"
                         f"extendedKeyUsage={extended}\n")
    expired = ["-startdate", "200101000000Z", "-enddate", "200102000000Z"]
    future = ["-startdate", "20990101000000Z", "-enddate", "20990102000000Z"]
    for name, dates in [("leaf", ["-days", "1"]), ("expired", expired), ("future", future),
                        ("wrong_eku", ["-days", "1", "-extensions", "wrong_eku"]),
                        ("no_sign", ["-days", "1", "-extensions", "no_sign"])]:
        openssl("ca", "-batch", "-config", "ca.cnf", "-in", "leaf.csr",
                *dates, "-notext", "-out", name + ".pem")
    openssl("x509", "-in", "leaf.pem", "-badsig", "-out", "bad_sig.pem")
    openssl("req", "-new", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=issuing CA",
            "-out", "issuer.csr", "-keyout", "issuer.key")
    openssl("ca", "-batch", "-config", "ca.cnf", "-in", "issuer.csr", "-days", "1",
            "-extensions", "issuing_ca", "-notext", "-out", "issuer.pem")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "issuer.pem", "-CAkey", "issuer.key",
            "-set_serial", "1", "-days", "1", "-extfile", "ca.cnf", "-extensions", "leaf",
            "-out", "issued.pem")
    (directory / "chain.pem").write_bytes((directory / "issued.pem").read_bytes()
                                          + (directory / "issuer.pem").read_bytes())
    verify = ["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", "fixture.test",
              "-CAfile", "ca.pem"]
    subprocess.run([*verify, "-untrusted", "issuer.pem", "issued.pem"], cwd=directory,
                   check=True, stdout=subprocess.DEVNULL)
    for cert, code in (("bad_sig", 7), ("wrong_eku", 26), ("issued", 20)):
        check = subprocess.run([*verify, cert + ".pem"], cwd=directory, capture_output=True)
        if check.returncode != 2 or f"error {code} at 0 depth".encode() not in check.stderr:
            raise RuntimeError(f"unexpected OpenSSL result for {cert}: {check.stderr!r}")


def signed_transcript(directory, profile):
    # Construct RFC 8446 section 4.4.3 independently of the Goose transcript.
    message = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + hashlib.sha256(b"fixture transcript").digest()
    sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", directory / "leaf.key"],
                                  input=message)
    body = b"\x04\x03" + len(sig).to_bytes(2, "big") + sig
    (directory / "cv.bin").write_bytes(b"\x0f" + len(body).to_bytes(3, "big") + body)
    for name in ("leaf", "bad_sig", "wrong_eku", "no_sign"):
        subprocess.run(["openssl", "x509", "-in", name + ".pem", "-outform", "DER",
                        "-out", name + ".der"], cwd=directory, check=True)
    # Two candidate keys and two different certificates per key. Preserve
    # insertion order within each priority tier. Exercise absent AKI too.
    for name, key, serial in (("other1", "unrelated", "21"), ("other2", "unrelated", "22"),
                              ("twin", "ca", "23")):
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", key + ".key", "-days", "2",
                        "-subj", "/CN=ca", "-set_serial", serial, "-outform", "DER",
                        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "subjectKeyIdentifier=hash",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                        "-out", name + ".der"], cwd=directory, check=True)
    ordered = ("other1", "ca", "unrelated", "twin", "other2")
    (directory / "ordered.der").write_bytes(b"".join((directory / (n + ".der")).read_bytes()
                                                     for n in ordered))
    (directory / "no_aki.cnf").write_text(
        "authorityKeyIdentifier=none\nsubjectAltName=DNS:fixture.test\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    subprocess.run(["openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
                    "-CAkey", "ca.key", "-set_serial", "42", "-days", "1",
                    "-extfile", "no_aki.cnf", "-outform", "DER", "-out", "no_aki.der"],
                   cwd=directory, check=True)
    inputs = ["ca.der", "leaf.der", "cv.bin", "bad_sig.der", "wrong_eku.der", "no_sign.der",
              "ordered.der", "no_aki.der", "other1.der"]
    command = compile_test("certificates", "aot", profile)
    subprocess.run([*command, "--allow-files", directory, "--", *(directory / n for n in inputs)],
                   check=True, timeout=10)


def exchange_with(command, directory, name, response, expected, *, host="fixture.test",
                  roots="ca", cert="leaf", reject=False, truncate=False,
                  option=None, request_bytes=REQUEST, alpn=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if option in ("split", "coalesce", "tamper"):
        ctx.num_tickets = 0  # exactly two application records after the handshake
    if alpn:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    names = []
    ctx.set_servername_callback(lambda sock, sni, context: names.append(sni))
    ctx.load_cert_chain(directory / (cert + ".pem"), directory / "leaf.key")
    server, client = socket.socketpair()
    server.settimeout(10)
    args = [directory / (roots + ".der"), option or host]
    if command[0] == "node":
        child = subprocess.Popen([*command, str(client.fileno()), *args],
                                 stdout=subprocess.PIPE, pass_fds=(client.fileno(),))
    else:
        child = subprocess.Popen([*command, "--allow-files", directory, "--", *args], stdin=client, stdout=client, stderr=subprocess.PIPE)
    with server, client, child as proc:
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
                    assert peer.selected_alpn_protocol() == ("http/1.1" if alpn else None)
                    assert peer.version() == "TLSv1.3"
                    request = bytearray()
                    while len(request) < len(request_bytes):
                        block = peer.recv(4096)
                        assert block, "premature EOF"
                        request.extend(block)
                    assert request == request_bytes, request
                    for part in response:
                        peer.sendall(part)
                    if option == "tamper":
                        try:
                            peer.recv(1)
                        except ssl.SSLError as exc:
                            assert exc.reason == "SSLV3_ALERT_BAD_RECORD_MAC", exc
                        else:
                            raise AssertionError("missing bad_record_mac alert")
                    elif truncate:
                        peer.shutdown(socket.SHUT_WR)
                    else:
                        assert peer.recv(1) == b""
            stdout, stderr = proc.communicate(timeout=10)
            result = stderr if stdout is None else stdout
            assert proc.returncode == 0
            assert names == [host], names
            assert result == expected, (name, result, expected)
        finally:
            if proc.poll() is None:
                proc.kill()
    print("ok", name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=["wasm32", "wasm64", "aot"], default="aot")
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    parser.add_argument("--public-verify", action="store_true", help="evaluate the P-256 0.9.5 public verifier")
    options = parser.parse_args()
    if options.public_verify and options.target != "aot":
        parser.error("public verifier evaluation requires the direct AOT profile")
    target = options.target
    if target == "aot":
        subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    else:
        print("NOT RUN required Linux x64 AOT gate (secondary target selected)", flush=True)
    subprocess.run([sys.executable, "-B", ROOT / "scripts/prepare.py"], check=True)
    if options.public_verify:
        sys.path.insert(0, str(ROOT / "tests/dd"))
        import verify_provider
        verify_provider.select(BUILD)
    subprocess.run(compile_test("protocol", target, options.profile), timeout=10, check=True)
    subprocess.run(compile_test("crypto", target, options.profile), timeout=20, check=True)
    command = compile_test("client", target, options.profile)

    def exchange(*args, **kwargs):
        exchange_with(command, *args, **kwargs)

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        fd = ["--allow-files", directory, "--"] if target == "aot" else ["-1"]
        cancelled = subprocess.check_output(
            [*command, *fd, directory / "ca.der", "cancel.test"], stderr=subprocess.STDOUT, timeout=10)
        assert cancelled == b"ok cancelled before first write\n", cancelled
        print(cancelled.decode().strip())
        fields = b"Set-Cookie: a\r\nSet-Cookie: b\r\nContent-Length: 3\r\n"
        exchange(directory, "verified POST", [b"HTTP/1.1 200 OK\r", b"\n" + fields + b"\r\nx", b"\x00y"],
                 b"3\n0\n200\n" + fields + b"\r\nx\x00y")
        if target == "aot":
            parts = [b"HTTP/1.1 200 OK\r\n" + fields + b"\r\nx", b"\x00y"]
            for mode in ("split", "coalesce", "tamper"):
                expected = b"-3\n0\n" if mode == "tamper" else b"3\n0\n200\n" + fields + b"\r\nx\x00y"
                exchange(directory, "TLS records " + mode, parts, expected, option=mode)
        exchange(directory, "intermediate CA", [b"HTTP/1.1 204 No Content\r\n\r\n"],
                 b"3\n0\n204\n\r\n", cert="chain")
        exchange(directory, "missing intermediate", [], b"-3\n6\n", cert="issued", reject=True)
        exchange(directory, "no ALPN selection", [b"HTTP/1.1 204 No Content\r\n\r\n"],
                 b"3\n0\n204\n\r\n", alpn=False)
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
        exchange(directory, "invalid issuer signature", [], b"-3\n3\n", cert="bad_sig", reject=True)
        exchange(directory, "wrong EKU", [], b"-3\n10\n", cert="wrong_eku", reject=True)
        exchange(directory, "expired leaf", [], b"-3\n4\n", cert="expired", reject=True)
        exchange(directory, "not yet valid leaf", [], b"-3\n5\n", cert="future", reject=True)
        if target == "aot":
            signed_transcript(directory, options.profile)
            stream_binary, = compile_test("stream", target, options.profile)
            check_stream(stream_binary, directory)
        else:
            print("NOT RUN signed transcript and streaming handshake tests require the primary AOT host")


if __name__ == "__main__":
    main()
