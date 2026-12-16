"""Compare the opt-in AOT worker boundary with DD's existing native adapter."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from reference import (CHUNKED, FIXED, GZIP, PARTIAL, REDIRECT, URL,
                       build_reference, oracle)
from stage import ROOT, stage_worker
from test import REQUEST, certificates, compile_test


def payload(url=URL, method="POST"):
    return json.dumps(dict(method=method, url=url, headers=[["X-Test", "goose"]],
                           body_b64="YQBi" if method == "POST" else ""))


def worker(binary, directory, response, *, cert="leaf", roots="ca", host="fixture.test",
           method="POST", reject=False, stall=None, rules=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(directory / (cert + ".pem"), directory / "leaf.key")
    url = URL.replace("fixture.test", host)
    command = [binary, "--allow-files", directory, "--", directory / (roots + ".der"),
               rules or (host + ":8443\n"), payload(url, method), stall or "normal"]
    server, client = socket.socketpair()
    server.settimeout(8)
    with server, client, tempfile.TemporaryFile() as result, subprocess.Popen(
            command, stdin=client, stdout=client, stderr=result) as process:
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
                    assert not reject
                    assert peer.selected_alpn_protocol() == "http/1.1"
                    request = bytearray()
                    while b"\r\n\r\n" not in request:
                        block = peer.recv(4096)
                        assert block
                        request.extend(block)
                    if method == "POST":
                        while len(request) < len(REQUEST):
                            block = peer.recv(4096)
                            assert block
                            request.extend(block)
                        assert request == REQUEST
                    else:
                        assert request.startswith(method.encode() + b" /check?q=1 HTTP/1.1\r\n")
                    peer.sendall(response)
                    if stall == "timeout":
                        time.sleep(0.55)
                    if stall or response == PARTIAL:
                        peer.shutdown(socket.SHUT_WR)
                    else:
                        assert peer.recv(1) == b""
            process.wait(timeout=5)
            result.seek(0)
            data = result.read()
            assert process.returncode == 0, data
            return json.loads(data)
        finally:
            if process.poll() is None:
                process.kill()


def expected_worker(ref):
    assert ref.status > 0
    fields = []
    for line in ref.headers.split(b"\r\n"):
        if line.startswith(b"HTTP/"):
            fields.clear()
        elif line:
            k, v = line.split(b":", 1)
            fields.append([k.decode(), v.strip().decode()])
    return dict(status=ref.status, url=ref.url_or_error.decode(), headers=fields,
                body_b64=base64.b64encode(ref.body).decode())


def compare(binary, directory):
    # An empty stdout proves the worker did not even send a ClientHello.
    for url, rules in [(URL, ""), (URL, "fixture.test:443\n"), (URL, "other.test\n"),
                       ("https://user@fixture.test/path", "*\n"),
                       ("https://fixture.test.evil/path", "fixture.test\n"),
                       ("https://fixture.test:8443@other.test/path", "*\n")]:
        result = subprocess.run([binary, "--", "-", rules, payload(url), "normal"],
                                capture_output=True, timeout=5, check=True)
        assert not result.stdout
        assert json.loads(result.stderr) == {"error": "destination not allowed by egress_allow_hosts"}
    print("ok DD worker policy denials before TLS")
    for name, response, method, rules in [
        ("POST", FIXED, "POST", "FIXTURE.TEST\n"), ("GET", CHUNKED, "GET", "*\n"),
        ("redirect", REDIRECT, "POST", "fixture.test:8443\n"),
        ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", "HEAD", "*\n"),
        ("404", b"HTTP/1.1 404 Missing\r\nContent-Length: 3\r\n\r\nerr", "GET", "*\n"),
    ]:
        expected = expected_worker(oracle(directory, response, method=method))
        actual = worker(binary, directory, response, method=method, rules=rules)
        assert actual == expected, (actual, expected)
        print("ok DD worker parity", name)
    for name, opts, error in [
        ("expired", dict(cert="expired", reject=True), "TLS"),
        ("wrong host", dict(host="other.test", reject=True), "TLS"),
        ("unrelated CA", dict(roots="unrelated", reject=True), "TLS"),
        ("cancel", dict(stall="cancel"), "cancelled"),
        ("timeout", dict(stall="timeout"), "timeout"),
        ("early EOF", {}, "incomplete"),
    ]:
        assert oracle(directory, PARTIAL, **opts).status == -1
        actual = worker(binary, directory, PARTIAL, **opts)
        assert actual["error"].startswith(error), actual
        print("ok DD worker failure class", name)
    assert oracle(directory, GZIP).body == b"zipped"
    assert worker(binary, directory, GZIP) == {"error": "content decoding unavailable"}
    print("GAP gzip is decoded by libcurl and rejected in the Goose adapter")
    expected = expected_worker(oracle(directory, FIXED))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: worker(binary, directory, FIXED), range(8)))
    assert results == [expected] * 8
    print("ok eight isolated workers, four concurrent processes")
    print("NOT RUN DD event loop, live DNS, slot reuse, in-process thread safety, WASI hosts")


def main():
    if not __debug__:
        raise SystemExit("Tests require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    options = parser.parse_args()
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT / "scripts/prepare.py"], check=True)
    build_reference()
    stage_worker()
    binary, = compile_test("worker", "aot", options.profile, ROOT / "tests/dd")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        compare(binary, directory)


if __name__ == "__main__":
    main()
