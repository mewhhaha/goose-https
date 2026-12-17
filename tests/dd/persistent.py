"""Matched fresh and persistent connections. Full verification on every handshake."""
import argparse
from contextlib import ExitStack
import math
from pathlib import Path
import select
import socket
import statistics
import struct
import tempfile
from time import perf_counter_ns

from bench import LARGE, PACKET, endpoint, read_exact, resources
from distro import package
from instrument import FRAME, TIMES, COUNTS
from native import build
from peer import closed, context, listener
from reference import FIXED, URL, build_reference, certificates
from stage import DD
from test import REQUEST


def connect(sock, ctx):
    raw, _ = sock.accept()
    raw.settimeout(5)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    peer = ctx.wrap_socket(raw, server_side=True)
    assert peer.version() == "TLSv1.3" and not peer.session_reused
    assert peer.cipher()[0] == "TLS_AES_256_GCM_SHA384"
    assert peer.selected_alpn_protocol() == "http/1.1"
    return peer


def request(peer, keep=True):
    expected = REQUEST.replace(b"Connection: close\r\n", b"") if keep else REQUEST
    data = read_exact(peer, len(expected))
    assert b"\r\n\r\n" in data, data
    head, body = data.split(b"\r\n\r\n", 1)
    assert sorted(head.split(b"\r\n")) == sorted(expected.split(b"\r\n\r\n")[0].split(b"\r\n")), data
    assert body == b"a\0b"


def result(channel, reply, costs, fresh, first):
    status, u, h, b = struct.unpack("<4I", read_exact(channel, 16))
    assert status == 200 and u == len(URL) and h <= 65536 and b <= 65536
    assert read_exact(channel, u) == URL.encode()
    headers = read_exact(channel, h)
    raw, body = reply.split(b"\r\n\r\n", 1)
    assert headers in (raw + b"\r\n\r\n", raw.split(b"\r\n", 1)[1] + b"\r\n")
    assert read_exact(channel, b) == body
    if costs:
        values = FRAME.unpack(read_exact(channel, FRAME.size))
        d = dict(zip(TIMES + COUNTS, values, strict=True))
        assert d["ca_checks"] == d["cv_checks"] == int(fresh), d
        assert d["cert_parses"] == 149 * first + 5 * fresh, d
        assert (d["hello"] > 0) == fresh and d["trust_read"] > 0


def paired(directory, binary, keep, count, reply, costs):
    with ExitStack() as stack:
        cancel, signal = socket.socketpair()
        stack.enter_context(cancel)
        stack.enter_context(signal)
        trust = directory / "trust"
        sockets, names, peers, workers, clocks, fds = {}, {}, {}, {}, {}, {}
        for name in ("goose", "curl"):
            sock = sockets[name] = stack.enter_context(listener())
            port = str(sock.getsockname()[1])
            command = ([binary, "--allow-files", trust, "--", trust, "-", "-", port, "5000",
                        str(cancel.fileno()), "goose-installed", "on", "keep" if keep else "fresh"]
                       if name == "goose" else [DD / "transport", port, trust / "ca-certificates.crt",
                                                "keep" if keep else "cache", "on"])
            workers[name] = stack.enter_context(endpoint(name, command, cancel, count+1))
            names[name], clocks[name], fds[name] = [], [], []
        ctx = context(directory)
        ctx.set_ecdh_curve("X25519")
        # Each arm gets one checked, untimed request. All measured requests
        # use the same processes and CA file. Only the connection policy varies.
        for i in range(count + 1):
            for name in (("curl", "goose") if i % 2 else ("goose", "curl")):
                sock = sockets[name]
                channel, pid = workers[name]
                start = perf_counter_ns()
                channel.sendall(PACKET)
                fresh = not keep or i == 0
                if fresh:
                    ctx.set_servername_callback(lambda conn, server, ctx: names[name].append(server))
                    peers[name] = connect(sock, ctx)
                peer = peers[name]
                request(peer, keep)
                peer.sendall(reply)
                result(channel, reply, name == "goose" and costs, fresh, i == 0)
                end = perf_counter_ns()
                if not keep:
                    closed(peer)
                    peer.close()
                if i:
                    clocks[name].append((end - start) / 1e6)
                fds[name].append(resources(pid)[0])
                assert not select.select([sock], [], [], 0)[0], "unexpected extra connection"
        for name in workers:
            assert names[name] == ["fixture.test"] * (1 if keep else count + 1)
            if name == "goose":
                assert len(set(fds[name])) == 1
            times = sorted(clocks[name])
            print(name, "reused" if keep else "fresh", "3B" if reply == FIXED else "64KiB",
                  f"n={count} handshakes_including_warmup={len(names[name])}",
                  f"median={statistics.median(times):.3f}ms p95={times[math.ceil(.95*count)-1]:.3f}ms",
                  f"fds={min(fds[name])}..{max(fds[name])}", flush=True)
    if keep:
        for peer in peers.values():
            closed(peer)
            peer.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=("fast", "release"))
    parser.add_argument("--count", type=int, default=30)
    parser.add_argument("--costs", action="store_true")
    opts = parser.parse_args()
    if not __debug__ or not 1 <= opts.count <= 63:
        raise SystemExit("Use assertions and 1..63 samples per lease")
    binary = build(opts.profile, "bench_worker", costs=opts.costs)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        trust = directory / "trust"
        trust.mkdir()
        (trust / "ca-certificates.crt").write_bytes(package()[2] + (directory / "ca.pem").read_bytes())
        for reply in (FIXED, LARGE):
            for keep in (False, True):
                paired(directory, binary, keep, opts.count, reply, opts.costs)


if __name__ == "__main__":
    main()
