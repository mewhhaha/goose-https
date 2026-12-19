"""Compare the opt-in AOT worker boundary with DD's existing native adapter."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import subprocess
import tempfile

from reference import (CHUNKED, FIXED, GZIP, PARTIAL, REDIRECT, URL,
                       build_reference, certificate_rejected, oracle)
from native import build
import coding
import bundle
from stage import DD
from slots import slots
from peer import context, listener, serve
from test import certificates


def payload(url=URL, method="POST"):
    return json.dumps(dict(method=method, url=url, headers=[["X-Test", "goose"]],
                           body_b64="YQBi" if method == "POST" else ""))


def worker(binary, directory, response, *, cert="leaf", roots="ca", host="fixture.test",
           method="POST", reject=False, stall=None, rules=None, request=None, refuse=False,
           mode="goose", unavailable=False, sysroot=None):
    ctx = context(directory, cert)
    url = URL.replace("fixture.test", host)
    cancel, signal = socket.socketpair()
    with listener() as sock, cancel, signal, socket.socket() as reserved:
        port = sock.getsockname()[1]
        if refuse:
            # Reserve a port without listening. No other process can take it.
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        snapshot = mode in ("goose-bundle", "goose-installed")
        grant = directory / "trust" if snapshot else directory
        source = grant if snapshot else directory / (roots + ".der")
        if mode in ("goose-debian", "goose-rhel"):
            source = (sysroot or directory) / "etc"
            grant = source / ("ssl/certs" if mode == "goose-debian" else "pki/ca-trust/extracted/pem")
        command = [binary, "--allow-files", grant, "--", source,
                   host + ":8443\n" if rules is None else rules, request or payload(url, method),
                   str(port), "900" if stall in ("timeout", "handshake") else "5000",
                   str(cancel.fileno()), mode]
        if unavailable:
            result = subprocess.run(command, input=b"", pass_fds=(cancel.fileno(),),
                                    capture_output=True, timeout=5, check=True)
            assert result.stdout
            return json.loads(result.stderr)
        # Start the test-only old adapter even in Goose mode. Its count
        # must be zero unless preselected and policy actually permitted it.
        ca = "system" if mode == "system" else directory / (roots + ".pem")
        route = [DD / "transport", str(port), ca, str(cancel.fileno())]
        if mode == "system" and sysroot:
            route.append(sysroot)
        legacy, app = socket.socketpair()
        with legacy, app, subprocess.Popen(route, stdin=legacy, stdout=legacy,
                                          pass_fds=(cancel.fileno(),),
                                          stderr=subprocess.PIPE) as curl:
            legacy.close()
            try:
                with tempfile.TemporaryFile() as reply, subprocess.Popen(
                        command, pass_fds=(cancel.fileno(),), stdin=app,
                        stdout=app, stderr=reply) as proc:
                    app.close()
                    try:
                        selected = mode in ("curl", "decode", "system")
                        if response is not None:
                            serve(sock, ctx, response, method, reject, stall,
                                  lambda: signal.sendall(b"x"), exact=not selected, host=host,
                                  coded=mode == "goose-coded")
                        proc.communicate(timeout=12)
                        reply.seek(0)
                        data = reply.read()
                        assert proc.returncode == 0, data
                        _, count = curl.communicate(timeout=5)
                        assert curl.returncode == 0, count
                        assert int(count) == int(selected and response is not None), count
                        return json.loads(data)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
            finally:
                if curl.poll() is None:
                    curl.kill()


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


def compare(binary, directory, profile, *, public_verify=False):
    (directory / "trust").mkdir()
    # Even a TCP connect without a ClientHello would fail the listener check.
    for url, rules in [(URL, ""), (URL, "fixture.test:443\n"), (URL, "other.test\n"),
                       ("https://user@fixture.test/path", "*\n"),
                       ("https://fixture.test.evil/path", "fixture.test\n"),
                       ("https://fixture.test:8443@other.test/path", "*\n")]:
        for mode in ("goose", "goose-coded", "goose-bundle", "goose-installed", "curl", "system", "decode"):
            result = worker(binary, directory, None, rules=rules, request=payload(url), mode=mode)
            assert result == {"error": "destination not allowed by egress_allow_hosts"}
    for bad in [payload(method="PUT"), payload().replace("X-Test", "Host"),
                payload().replace("X-Test", "Accept-Encoding")]:
        for mode in ("goose", "goose-coded", "goose-bundle", "goose-installed", "curl"):
            assert "error" in worker(binary, directory, None, request=bad, mode=mode)
    (directory / "bad.der").write_bytes(b"invalid")
    assert "error" in worker(binary, directory, None, roots="bad")
    assert worker(binary, directory, None, refuse=True) == {"error": "connect failed"}
    assert worker(binary, directory, PARTIAL, stall="handshake") == {"error": "timeout"}
    print("ok DD policy, local validation before TCP, refused connect and stalled handshake")
    for name, response, method, rules in [
        ("POST", FIXED, "POST", "FIXTURE.TEST\n"), ("GET", CHUNKED, "GET", "*\n"),
        ("redirect", REDIRECT, "POST", "fixture.test:8443\n"),
        ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", "HEAD", "*\n"),
        ("404", b"HTTP/1.1 404 Missing\r\nContent-Length: 3\r\n\r\nerr", "GET", "*\n"),
    ]:
        expected = expected_worker(oracle(directory, response, method=method))
        actual = worker(binary, directory, response, method=method, rules=rules)
        assert actual == expected, (actual, expected)
        old = worker(binary, directory, response, method=method, rules=rules, mode="curl")
        assert old == expected, (old, expected)
        print("ok DD worker parity", name)
    expected = expected_worker(oracle(directory, FIXED, cert="chain"))
    assert worker(binary, directory, FIXED, cert="chain") == expected
    assert worker(binary, directory, FIXED, mode="curl", cert="chain") == expected
    print("ok DD intermediate CA")
    for name, opts, error in [
        ("missing intermediate", dict(cert="issued", reject=True), "TLS"),
        ("not yet valid", dict(cert="future", reject=True), "TLS"),
        ("expired", dict(cert="expired", reject=True), "TLS"),
        ("issuer signature", dict(cert="bad_sig", reject=True), "TLS"),
        ("wrong EKU", dict(cert="wrong_eku", reject=True), "TLS"),
        ("wrong host", dict(host="other.test", reject=True), "TLS"),
        ("unrelated CA", dict(roots="unrelated", reject=True), "TLS"),
        ("cancel", dict(stall="cancel"), "cancelled"),
        ("timeout", dict(stall="timeout"), "timeout"),
        ("early EOF", {}, "incomplete"),
    ]:
        baseline = oracle(directory, PARTIAL, **opts)
        assert baseline.status == -1
        if error == "TLS":
            certificate_rejected(baseline, opts.get("cert"))
        actual = worker(binary, directory, PARTIAL, **opts)
        assert actual["error"].startswith(error), actual
        print("ok DD worker failure class", name)
    # A legal first chunk crosses several TLS reads. Even though its
    # parser buffer has been consumed, it counts against the next chunk.
    chunk = bytes(range(256)) * 256
    prefix = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n" + chunk + b"\r\n"
    assert worker(binary, directory, prefix + b"7f0001\r\n") == {"error": "invalid or unsupported exchange"}
    assert worker(binary, directory, prefix + b"!\r\n") == {"error": "invalid or unsupported exchange"}
    complete = prefix + b"0\r\n\r\n"
    assert worker(binary, directory, complete) == expected_worker(oracle(directory, complete))
    print("ok atomic DD result after multi-record chunk, cumulative overflow and bad framing")
    assert oracle(directory, GZIP).body == b"zipped"
    decoded = worker(binary, directory, GZIP, mode="decode")
    assert decoded == dict(status=200, url=URL, headers=[], body_b64="emlwcGVk"), decoded
    assert worker(binary, directory, None, mode="unknown") == {"error": "unknown transport"}
    assert worker(binary, directory, None, mode="curl", unavailable=True) == {
        "error": "legacy transport unavailable"}
    for mode, opts in [("system", {}), ("curl", dict(cert="expired")),
                       ("decode", dict(host="other.test")), ("curl", dict(roots="unrelated"))]:
        error = worker(binary, directory, FIXED, mode=mode, reject=True, **opts)
        assert "certificate" in error["error"].lower(), error
    for stall, reason in [("cancel", "aborted"), ("timeout", "timeout")]:
        failed = worker(binary, directory, PARTIAL, mode="curl", stall=stall)
        assert reason in failed["error"].lower(), failed
    print("ok selected fallback cancellation and deadline during stalled POST")
    assert "error" in worker(binary, directory, PARTIAL, mode="curl")
    conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nxy"
    assert "error" in worker(binary, directory, conflict)
    print("ok preselected rollback, gzip decode, system trust rejection, no replay")
    assert worker(binary, directory, GZIP) == decoded
    bundle.check(binary, directory, worker, expected_worker)
    coding.check(binary, directory, worker, expected_worker)
    expected = expected_worker(oracle(directory, FIXED))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: worker(binary, directory, FIXED), range(8)))
    assert results == [expected] * 8
    print("ok eight isolated workers, four concurrent processes")
    slots(build(profile, "dd_pool", public_verify=public_verify), directory, payload(), expected)
    print("NOT RUN DD event loop, live DNS, shared-memory threads, WASI hosts")


def main():
    if not __debug__:
        raise SystemExit("Tests require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    parser.add_argument("--public-verify", action="store_true", help="evaluate the P-256 0.9.5 public verifier")
    options = parser.parse_args()
    binary = build(options.profile, public_verify=options.public_verify)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        compare(binary, directory, options.profile, public_verify=options.public_verify)


if __name__ == "__main__":
    main()
