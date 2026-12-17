"""Measure complete DD replies, including output transfer to the controller."""
import argparse
from contextlib import ExitStack
import gzip
import io
from hashlib import sha256
from itertools import permutations
from pathlib import Path
import select
import socket
from statistics import median
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

from bench import PACKET, endpoint, process_cpu, read_exact, resources
from coding import fixed
from native import BUILD, ROOT, build
from peer import closed, context, listener
from persistent import connect
from reference import CODINGS, URL, build_reference, certificates
from stage import DD
import stock
from test import REQUEST


def request(channel, sock, ctx, response, plain):
    expected = REQUEST.replace(b"identity", CODINGS)
    channel.sendall(PACKET)
    with connect(sock, ctx) as peer:
        head, body = read_exact(peer, len(expected)).split(b"\r\n\r\n", 1)
        assert sorted(head.split(b"\r\n")) == sorted(expected.split(b"\r\n\r\n")[0].split(b"\r\n"))
        assert body == b"a\0b"
        peer.sendall(response)
        status, u, h, b = struct.unpack("<4I", read_exact(channel, 16))
        assert status == 200 and u == len(URL) and h <= 65536 and b == len(plain)
        assert read_exact(channel, u) == URL.encode()
        fields = read_exact(channel, h)
        assert fields.removeprefix(b"HTTP/1.1 200 OK\r\n").rstrip(b"\r\n") == response.split(
            b"\r\n\r\n", 1)[0].split(b"\r\n", 1)[1]
        result = read_exact(channel, b)
        end = time.perf_counter_ns()
        closed(peer)
    assert result == plain and not select.select([sock], [], [], 0)[0]
    return end


def measure(directory, binary, before, rounds, mode, plain, wire):
    response = fixed(wire, mode.encode())
    ctx = context(directory)
    ctx.set_ecdh_curve("X25519")
    names = []
    ctx.set_servername_callback(lambda conn, name, ctx: names.append(name))
    with ExitStack() as stack:
        cancel, wake = socket.socketpair()
        stack.enter_context(cancel)
        stack.enter_context(wake)
        sock = stack.enter_context(listener())
        port = str(sock.getsockname()[1])
        commands = {name: [path, "--allow-files", directory, "--", directory/"ca.der", "-", "-", port,
                           "5000", str(cancel.fileno()), "goose-coded", "on", "fresh"]
                    for name, path in [("before", before), ("goose", binary)]}
        commands["curl"] = [DD/"transport", port, directory/"ca.pem", "coded", "on"]
        workers = {name: stack.enter_context(endpoint(name, cmd, cancel, rounds+1))
                   for name, cmd in commands.items()}
        rows = {name: [] for name in commands}
        orders = list(permutations(commands))
        for turn in range(rounds+1):
            for name in orders[(turn-1) % len(orders)]:
                pipe, pid = workers[name]
                cpu = process_cpu(pid)
                begin = time.perf_counter_ns()
                end = request(pipe, sock, ctx, response, plain)
                elapsed = process_cpu(pid)-cpu
                if turn:
                    rows[name].append(((end-begin)/1e6, elapsed/1e6, resources(pid)[1]))
        assert names == ["fixture.test"] * ((rounds+1)*3)
        for name, values in rows.items():
            wall, cpu, high = zip(*values, strict=True)
            print(mode, len(plain), len(wire), name, rounds, f"wall_ms={median(wall):.3f}",
                  f"cpu_ms={median(cpu):.3f}", f"peak_KiB={max(high)}", flush=True)


def baseline(work):
    revision = "4cc4fff55c830ea64564a9b11484256bbb3cdb00"
    data = subprocess.check_output(["git", "archive", revision], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(work, filter="data")
    (work/"build").mkdir()
    (work/"build"/"deps").symlink_to(BUILD/"deps")
    subprocess.run([sys.executable, "-B", "-c",
                    "from native import build; build('release', 'bench_worker')"],
                   cwd=work/"tests/dd", check=True)
    binary = work/"build/bench_worker-tcp-release"
    assert sha256(binary.read_bytes()).hexdigest() == "eb37795f1828253506a11b0a44b0a665f9a742aca6bca313ff5bfe180d72afc1"
    return binary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=6, choices=(6, 12, 18, 24))
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    binary = build("release", "bench_worker")
    build_reference()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp, tempfile.TemporaryDirectory() as certs:
        before = baseline(Path(tmp))
        for path in (before, binary):
            print(path.name, sha256(path.read_bytes()).hexdigest())
        assert binary.read_bytes() != before.read_bytes()
        directory = Path(certs)
        certificates(directory)
        for size in (262144, 8388608):
            data = bytes(range(256)) * (size//256)
            for mode, wire in [("identity", data), ("gzip", gzip.compress(data, mtime=0)),
                               ("deflate", zlib.compress(data)), ("br", stock.brotli(data)),
                               ("zstd", stock.zstd(data))]:
                measure(directory, binary, before, args.rounds, mode, data, wire)


if __name__ == "__main__":
    main()
