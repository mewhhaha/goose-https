"""Paired 2-arm quick benchmark: goose-https worker vs native C DD/libcurl + OpenSSL.

For the full 3-arm / 6-rotation B17 release gate with pinned control baselines,
p95 regression checks, and per-round scoring, run tests/dd/persistent.py and
tests/dd/b17.py.
"""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import math
from pathlib import Path
import select
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tests/dd"))

from native import BUILD, build
from stage import DD, fetch
from test import REQUEST, certificates

URL = "https://fixture.test:8443/check?q=1"
FIELDS = [b"POST", URL.encode(), b"X-Test: goose\n", b"a\x00b"]
PACKET = struct.pack("<5I", 5000, *map(len, FIELDS)) + b"".join(FIELDS)
FIXED = (b"HTTP/1.1 200 OK\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n"
         b"Content-Length: 3\r\n\r\nx\x00y")
LARGE = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n" + bytes(range(256)) * 256


def build_stock():
    fetch()
    out = DD / "stock_transport"
    with tempfile.TemporaryDirectory(dir=DD) as tmp:
        binary = Path(tmp) / "stock_transport"
        subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", DD,
             ROOT / "tests/dd/stock_transport.c", "-pthread", "-lcurl", "-o", binary],
            check=True,
        )
        binary.replace(out)
    return out


def ca_bundle(directory):
    parts = []
    for candidate in (
        Path("/etc/ssl/certs/ca-certificates.crt"),
        Path("/etc/ca-certificates/extracted/tls-ca-bundle.pem"),
    ):
        if candidate.exists():
            inside = False
            block = []
            for raw in candidate.read_text().splitlines():
                line = raw.strip()
                if line == "-----BEGIN CERTIFICATE-----":
                    inside = True
                    block = [line]
                elif inside:
                    block.append(line)
                    if line == "-----END CERTIFICATE-----":
                        parts.append("\n".join(block) + "\n")
                        inside = False
            if parts:
                break
    return "".join(parts).encode() + (directory / "ca.pem").read_bytes()


@contextmanager
def listener():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        sock.settimeout(5)
        yield sock


def tls_context(directory):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(directory / "leaf.pem", directory / "leaf.key")
    ctx.set_ecdh_curve("X25519")
    return ctx


@contextmanager
def endpoint(name, command, cancel, expected):
    client, worker = socket.socketpair()
    client.settimeout(15)
    with client, worker, subprocess.Popen(
            command, stdin=worker, stdout=worker, stderr=subprocess.PIPE,
            pass_fds=(cancel.fileno(),)) as proc:
        worker.close()
        try:
            yield client, proc.pid
            client.shutdown(socket.SHUT_WR)
            assert not client.recv(1), "unexpected trailing result"
            _, errors = proc.communicate(timeout=5)
            assert proc.returncode == 0, errors
            assert errors == (f"{expected}\n".encode() if name == "curl" else b""), errors
        finally:
            if proc.poll() is None:
                proc.kill()


def read_exact(channel, size):
    result = bytearray()
    while len(result) < size:
        part = channel.recv(size - len(result))
        assert part, "short transport reply"
        result.extend(part)
    return result


def process_cpu_ms(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(stat[11]) + int(stat[12])) * 10.0  # 100 Hz jiffies -> ms
    except OSError:
        return 0.0


def accept_tls(sock, ctx):
    raw, _ = sock.accept()
    raw.settimeout(10)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    peer = ctx.wrap_socket(raw, server_side=True)
    assert peer.version() == "TLSv1.3" and not peer.session_reused
    assert peer.cipher()[0] == "TLS_AES_256_GCM_SHA384"
    assert peer.selected_alpn_protocol() == "http/1.1"
    return peer


def read_request(peer, keep):
    expected = REQUEST.replace(b"Connection: close\r\n", b"") if keep else REQUEST
    data = read_exact(peer, len(expected))
    head, body = data.split(b"\r\n\r\n", 1)
    assert sorted(head.split(b"\r\n")) == sorted(expected.split(b"\r\n\r\n")[0].split(b"\r\n")), data
    assert body == b"a\0b"


def check_reply(channel, reply):
    status, u, h, b = struct.unpack("<4I", read_exact(channel, 16))
    assert status == 200 and u == len(URL) and h <= 65536 and b <= 65536
    assert read_exact(channel, u) == URL.encode()
    headers = read_exact(channel, h)
    raw, body = reply.split(b"\r\n\r\n", 1)
    assert headers in (raw + b"\r\n\r\n", raw.split(b"\r\n", 1)[1] + b"\r\n")
    assert read_exact(channel, b) == body


def closed(peer):
    try:
        assert peer.recv(1) == b""
    except (ConnectionResetError, BrokenPipeError):
        pass


def run_cell(directory, binary, stock_bin, keep, count, reply, rotation=0):
    with ExitStack() as stack:
        cancel, signal = socket.socketpair()
        stack.enter_context(cancel)
        stack.enter_context(signal)
        trust = directory / "trust"
        sockets, names, peers, workers, clocks = {}, {}, {}, {}, {}
        arms = {"goose": binary, "curl": stock_bin}
        orders = [("goose", "curl"), ("curl", "goose")]
        for name, executable in arms.items():
            sock = sockets[name] = stack.enter_context(listener())
            port = str(sock.getsockname()[1])
            cmd = (
                [executable, "--allow-files", trust, "--", trust, "-", "-", port, "5000",
                 str(cancel.fileno()), "goose-installed", "on", "keep" if keep else "fresh"]
                if name == "goose"
                else [executable, port, trust / "ca-certificates.crt",
                      "keep" if keep else "cache", "on"]
            )
            workers[name] = stack.enter_context(endpoint(name, cmd, cancel, count + 1))
            names[name], clocks[name] = [], []
        ctx = tls_context(directory)
        for i in range(count + 1):
            order = orders[(rotation + i) % 2]
            for name in order:
                sock = sockets[name]
                channel, _pid = workers[name]
                start = perf_counter_ns()
                channel.sendall(PACKET)
                fresh = not keep or i == 0
                if fresh:
                    ctx.set_servername_callback(lambda conn, server, ctx: names[name].append(server))
                    peers[name] = accept_tls(sock, ctx)
                peer = peers[name]
                read_request(peer, keep)
                peer.sendall(reply)
                check_reply(channel, reply)
                end = perf_counter_ns()
                if not keep:
                    closed(peer)
                    peer.close()
                if i > 0:
                    clocks[name].append((end - start) / 1e6)
                assert not select.select([sock], [], [], 0)[0]
        for name in arms:
            assert names[name] == ["fixture.test"] * (1 if keep else count + 1)
    if keep:
        for peer in peers.values():
            closed(peer)
            peer.close()
    return clocks


def main():
    if not __debug__:
        raise SystemExit("assertions required (do not run with python -O)")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), default="release")
    parser.add_argument("--count", type=int, default=24)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--public-verify", action="store_true")
    opts = parser.parse_args()
    stock_bin = build_stock()
    if opts.no_build:
        suffix = "-p256-095" if opts.public_verify else ""
        binary = BUILD / f"bench_worker-tcp-{opts.profile}{suffix}"
    else:
        binary = build(opts.profile, "bench_worker", public_verify=opts.public_verify)
    g_sha = sha256(binary.read_bytes()).hexdigest()[:12]
    s_sha = sha256(stock_bin.read_bytes()).hexdigest()[:12]
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        trust = directory / "trust"
        trust.mkdir()
        bundle = ca_bundle(directory)
        (trust / "ca-certificates.crt").write_bytes(bundle)
        n_certs = bundle.count(b"BEGIN CERTIFICATE")
        print(f"profile={opts.profile} count={opts.count} rounds={opts.rounds} "
              f"ca_certs={n_certs} ca_bytes={len(bundle)} goose_sha={g_sha} stock_sha={s_sha}", flush=True)
        print(f"{'cell':16s} {'goose_med':>10s} {'goose_p95':>10s} {'stock_med':>10s} "
              f"{'stock_p95':>10s} {'ratio':>8s} {'med_only':>8s}", flush=True)
        for label, reply, keep in (
            ("3B reused", FIXED, True),
            ("64KiB reused", LARGE, True),
            ("3B fresh", FIXED, False),
            ("64KiB fresh", LARGE, False),
        ):
            g_all, s_all = [], []
            for r in range(opts.rounds):
                clocks = run_cell(directory, binary, stock_bin, keep, opts.count, reply, r)
                g_all.extend(clocks["goose"])
                s_all.extend(clocks["curl"])
            g_all.sort()
            s_all.sort()
            n = len(g_all)
            g50 = statistics.median(g_all)
            g95 = g_all[math.ceil(0.95 * n) - 1]
            s50 = statistics.median(s_all)
            s95 = s_all[math.ceil(0.95 * n) - 1]
            ratio = g50 / s50
            verdict = "FASTER" if ratio < 1.0 else "SLOWER"
            print(f"{label:16s} {g50:9.3f}ms {g95:9.3f}ms {s50:9.3f}ms {s95:9.3f}ms "
                  f"{ratio:7.2f}x {verdict:>8s}", flush=True)


if __name__ == "__main__":
    main()
