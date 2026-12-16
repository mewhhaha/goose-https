"""Paired DD transfer measurements on the same local TLS server."""
import argparse
from contextlib import contextmanager, ExitStack
import math
from pathlib import Path
import platform
import socket
import ssl
import statistics
import struct
import subprocess
import tempfile
from time import perf_counter_ns

from native import build
from peer import context, listener, serve
from reference import FIXED, URL, build_reference
from stage import DD
from test import certificates

FIELDS = [b"POST", URL.encode(), b"X-Test: goose\n", b"a\x00b"]
PACKET = struct.pack("<5I", 5000, *map(len, FIELDS)) + b"".join(FIELDS)
LARGE = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n" + bytes(range(256)) * 256


@contextmanager
def endpoint(name, command, cancel, expected):
    client, worker = socket.socketpair()
    client.settimeout(7)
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


def transfer(channel, sock, ctx, reply, costs=None):
    channel.sendall(PACKET)
    stamps = serve(sock, ctx, reply, matched=True)
    status, u, h, b = struct.unpack("<4I", read_exact(channel, 16))
    assert status == 200 and u == len(URL) and h <= 65536 and b <= 65536
    assert read_exact(channel, u) == URL.encode()
    headers = read_exact(channel, h)
    raw, body = reply.split(b"\r\n\r\n", 1)
    # DD native includes the status line and blank line. Compare the
    # exact ordered final fields at the two APIs' shared boundary.
    assert headers in (raw + b"\r\n\r\n", raw.split(b"\r\n", 1)[1] + b"\r\n")
    assert read_exact(channel, b) == body
    if costs is not None:
        samples = struct.unpack("<7Q", read_exact(channel, 56))
        assert samples[0] >= samples[1] > 0 and all(samples[2:])
        costs.append([sample / 1e6 for sample in samples])
    return stamps


def resources(pid):
    path = Path("/proc") / str(pid)
    high = next(line for line in (path / "status").read_text().splitlines()
                if line.startswith("VmHWM:"))
    return len(list((path / "fd").iterdir())), int(high.split()[1])


def paired(binary, directory, count, label, reply, setting, costs=False):
    ctx = context(directory)
    ctx.set_ecdh_curve("X25519")
    cancel, signal = socket.socketpair()
    with listener() as sock, cancel, signal:
        port = str(sock.getsockname()[1])
        commands = {
            "goose": [binary, "--allow-files", directory, "--", directory / "ca.der",
                      "-", "-", port, "5000", str(cancel.fileno()), "goose", setting],
            "curl": [DD / "transport", port, directory / "ca.pem", "matched", setting],
        }
        for warm in [False, True]:
            times = {name: [] for name in commands}
            details = {"goose": [] if costs else None, "curl": None}
            spans = {name: [] for name in commands}
            with ExitStack() as stack:
                workers = {}
                initial = {}
                descriptors = {}
                if warm:
                    for name, command in commands.items():
                        channel, pid = stack.enter_context(endpoint(name, command, cancel, count+1))
                        workers[name] = channel, pid
                        transfer(channel, sock, ctx, reply, details[name])
                        if details[name] is not None:
                            details[name].clear()
                        initial[name] = resources(pid)
                        descriptors[name] = [initial[name][0]]
                for i in range(count):
                    for name in (reversed(commands) if i % 2 else commands):
                        start = perf_counter_ns()
                        if warm:
                            channel, pid = workers[name]
                            stamps = transfer(channel, sock, ctx, reply, details[name])
                        else:
                            with endpoint(name, commands[name], cancel, 1) as (channel, pid):
                                stamps = transfer(channel, sock, ctx, reply, details[name])
                        end = perf_counter_ns()
                        times[name].append((end - start) / 1e6)
                        spans[name].append([(b - a) / 1e6 for a, b in
                                            zip((start, *stamps), (*stamps, end))])
                        if warm:
                            # The single-exchange Goose driver must return to
                            # baseline. libcurl may retain a closing socket.
                            n, _ = resources(pid)
                            descriptors[name].append(n)
                            if name == "goose":
                                assert n == initial[name][0], (name, initial[name], n)
                for name, elapsed in times.items():
                    elapsed.sort()
                    info = ""
                    if warm:
                        _, peak = resources(workers[name][1])
                        counts = descriptors[name]
                        info = (f" fds={min(counts)}..{max(counts)}"
                                f" peak_kib={initial[name][1]}->{peak}")
                    stages = ("accept", "tls", "request", "response", "finish")
                    for stage, samples in zip(stages, zip(*spans[name])):
                        info += f" {stage}={statistics.median(samples):.3f}ms"
                    if details[name] is not None:
                        keys = ("start", "hello", "connect", "poll", "io", "handshake_feed", "body_feed")
                        for key, values in zip(keys, zip(*details[name]), strict=True):
                            info += f" {key}={statistics.median(values):.3f}ms"
                    print(f"{name} nodelay={setting} {label} {'warm' if warm else 'cold'} n={count} "
                          f"median={statistics.median(elapsed):.2f}ms "
                          f"p95={elapsed[math.ceil(.95 * count)-1]:.2f}ms{info}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    parser.add_argument("--nodelay", choices=["off", "on", "default", "all"], default="all")
    parser.add_argument("--costs", action="store_true", help="instrument a separate client build")
    opts = parser.parse_args()
    if not __debug__ or opts.count < 1:
        raise SystemExit("Benchmarks require assertions and positive --count")
    print(platform.platform(), platform.python_version(), ssl.OPENSSL_VERSION, flush=True)
    binary = build(opts.profile, "bench_worker", costs=opts.costs)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        for setting in (["default", "off", "on"] if opts.nodelay == "all" else [opts.nodelay]):
            paired(binary, directory, opts.count, "3B", FIXED, setting, opts.costs)
            paired(binary, directory, opts.count, "64KiB", LARGE, setting, opts.costs)


if __name__ == "__main__":
    main()
