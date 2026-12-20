"""Paired DD transfer measurements on the same local TLS server."""
import argparse
from contextlib import contextmanager, ExitStack
from itertools import permutations
import math
from pathlib import Path
import platform
import socket
import ssl
import statistics
import struct
import subprocess
import tempfile
from time import clock_gettime_ns, perf_counter_ns

from instrument import COUNTS, FRAME, SIGNATURE, TIMES, check_record_paths
from native import build
from peer import context, listener, serve
from reference import FIXED, URL, build_reference
from stage import DD
from test import certificates, compile_test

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
            assert errors == (f"{expected}\n".encode() if name.startswith("curl") else b""), errors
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


def transfer(channel, sock, ctx, reply, costs, reparse, installed_roots, *, reused=False):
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
        samples = FRAME.unpack(read_exact(channel, FRAME.size))
        data = dict(zip(TIMES + COUNTS, samples, strict=True))
        # The optimized build has no expiry-only parse to time.
        assert (data["expiry"] > 0) == reparse
        check_record_paths(data)
        fused = (data["open_hw"] > 0 and data["open_ctr"] == 0 and data["open_tag"] == 0
                 and data["open_hw"] <= data["open_aead"])
        split = (data["open_hw"] == 0 and data["open_ctr"] > 0 and data["open_tag"] > 0
                 and data["open_ctr"] + data["open_tag"] <= data["open_aead"])
        assert fused or split, data
        optional = {"expiry", "http_reset", "direct_records", "direct_bytes",
                    "receive_copy", "stage_copy", "staged_bytes", "plain_copy", "app_copy",
                    "path", "cv_leaf", "open_hw", "open_tag", "open_ctr"}
        optional.update(f"{phase}_{stage}" for phase in ("ca", "cv") for stage in SIGNATURE)
        if not installed_roots:
            optional.update(("trust_fill", "trust_match", "trust_io"))
        elif reused:
            assert data["trust_fill"] == data["trust_io"] == 0
            optional.update(("trust_fill", "trust_io"))
        else:
            assert data["trust_match"] == 0
            optional.add("trust_match")
        assert all(value for key, value in data.items() if key not in optional), data
        assert data["start"] >= data["hello"] + data["roots"]
        assert data["hello"] >= data["kem"] + data["ecdh"] + data["fallback"]
        assert data["handshake_feed"] >= data["shared"] + data["chain"] + data["cert_verify"]
        assert data["key_copies"] == (4 if reparse else 2)
        # On an installed cache hit, only the peer leaf and selected root are
        # parsed on a clean 1-hop path (2 parses); reparse adds leaf parses.
        imported = (0 if reused else installed_roots) if installed_roots else 1
        assert data["cert_parses"] == (7 if reparse else 2) + imported, data
        for phase, total in (("ca", "chain_sig"), ("cv", "cert_verify")):
            assert data[phase + "_checks"] == 1
            assert data[total] >= sum(data[f"{phase}_{stage}"] for stage in SIGNATURE)
        assert data["record_bytes"] >= b and data["body_bytes"] == b
        costs.append(samples)
    return stamps


def process_cpu(pid):
    # Linux MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED). Includes all
    # threads of this process. Fork children need their own clocks.
    return clock_gettime_ns((~int(pid) << 3) | 2)


def resources(pid):
    path = Path("/proc") / str(pid)
    high = next(line for line in (path / "status").read_text().splitlines()
                if line.startswith("VmHWM:"))
    # Field 3 follows the parenthesized process name. minflt and majflt are 10 and 12.
    fields = (path / "stat").read_text().rsplit(") ", 1)[1].split()
    return len(list((path / "fd").iterdir())), int(high.split()[1]), int(fields[7]), int(fields[9])


def paired(binary, directory, count, label, reply, setting, costs, controls, installed_roots):
    ctx = context(directory)
    ctx.set_ecdh_curve("X25519")
    cancel, signal = socket.socketpair()
    with listener() as sock, cancel, signal:
        port = str(sock.getsockname()[1])
        grant = directory / "trust" if installed_roots else directory
        mode = "goose-installed" if installed_roots else "goose"
        source = grant if installed_roots else grant / "ca.der"
        pem = grant / ("ca-certificates.crt" if installed_roots else "ca.pem")
        commands = {
            "goose": [binary, "--allow-files", grant, "--", source,
                      "-", "-", port, "5000", str(cancel.fileno()), mode, setting],
            "curl": [DD / "transport", port, pem, "matched", setting],
        }
        if installed_roots:
            commands["curl-reload"] = [DD / "transport", port, pem, "reload", setting]
            commands["curl"][3] = "cache"
        for name, control in controls.items():
            commands[name] = [control, *commands["goose"][1:]]
        orders = list(permutations(commands))
        for warm in [False, True]:
            times = {name: [] for name in commands}
            details = {name: [] if costs and not name.startswith("curl") else None for name in commands}
            spans = {name: [] for name in commands}
            with ExitStack() as stack:
                workers = {}
                initial = {}
                descriptors = {}
                if warm:
                    for name, command in commands.items():
                        channel, pid = stack.enter_context(endpoint(name, command, cancel, count+1))
                        workers[name] = channel, pid
                        transfer(channel, sock, ctx, reply, details[name], name == "reparse", installed_roots)
                        if details[name] is not None:
                            details[name].clear()
                        initial[name] = resources(pid)
                        descriptors[name] = [initial[name][0]]
                for i in range(count):
                    for name in orders[i % len(orders)]:
                        start = perf_counter_ns()
                        if warm:
                            channel, pid = workers[name]
                            stamps = transfer(channel, sock, ctx, reply, details[name], name == "reparse",
                                              installed_roots, reused=True)
                        else:
                            with endpoint(name, commands[name], cancel, 1) as (channel, pid):
                                stamps = transfer(channel, sock, ctx, reply, details[name], name == "reparse", installed_roots)
                        end = perf_counter_ns()
                        times[name].append((end - start) / 1e6)
                        spans[name].append([(b - a) / 1e6 for a, b in
                                            zip((start, *stamps), (*stamps, end))])
                        if warm:
                            # The single-exchange Goose driver must return to
                            # baseline. libcurl may retain a closing socket.
                            n, *_ = resources(pid)
                            descriptors[name].append(n)
                            if not name.startswith("curl"):
                                assert n == initial[name][0], (name, initial[name], n)
                for name in controls:
                    delta = [a - b for a, b in zip(times[name], times["goose"], strict=True)]
                    print(f"{name}-minus-goose nodelay={setting} {label} {'warm' if warm else 'cold'} "
                          f"n={count} paired_median={statistics.median(delta):.3f}ms "
                          f"positive={sum(d > 0 for d in delta)}", flush=True)
                for name, elapsed in times.items():
                    elapsed.sort()
                    info = ""
                    if warm:
                        _, peak, minor, major = resources(workers[name][1])
                        counts = descriptors[name]
                        info = (f" fds={min(counts)}..{max(counts)}"
                                f" peak_kib={initial[name][1]}->{peak}"
                                f" minflt={minor-initial[name][2]} majflt={major-initial[name][3]}")
                    stages = ("accept", "tls", "request", "response", "finish")
                    for stage, samples in zip(stages, zip(*spans[name])):
                        info += f" {stage}={statistics.median(samples):.3f}ms"
                    if details[name] is not None:
                        for key, values in zip(TIMES + COUNTS, zip(*details[name]), strict=True):
                            value = statistics.median(values)
                            info += f" {key}={value/1e6:.6f}ms" if key in TIMES else f" {key}={value:g}"
                    print(f"{name} nodelay={setting} {label} {'warm' if warm else 'cold'} n={count} "
                          f"median={statistics.median(elapsed):.2f}ms "
                          f"p95={elapsed[math.ceil(.95 * count)-1]:.2f}ms{info}", flush=True)


def storage(profile, directory):
    """Isolate trust setup and four appends from transport and verification."""
    command = compile_test("storage", "aot", profile, Path(__file__).resolve().parent)
    result = subprocess.run([*command, "--allow-files", directory, "--", directory / "ca.der"],
                            capture_output=True, timeout=15, check=True)
    assert not result.stderr, result.stderr
    samples = [tuple(map(int, line.split())) for line in result.stdout.splitlines()]
    assert len(samples) == 100 and all(len(row) == 4 and min(row) > 0 for row in samples)
    reloads, copies, fresh, refill = zip(*samples, strict=True)
    for label, first, second in (("read_parse_vs_pool_copy", reloads, copies),
                                 ("fresh_vs_cleared_64KiB", fresh, refill)):
        delta = [a - b for a, b in zip(first, second, strict=True)]
        print(f"storage {profile} {label} n={len(delta)} first={statistics.median(first):g}ns "
              f"second={statistics.median(second):g}ns paired_median={statistics.median(delta):g}ns",
              flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    parser.add_argument("--nodelay", choices=["off", "on", "default", "all"], default="all")
    parser.add_argument("--costs", action="store_true", help="instrument a separate client build")
    parser.add_argument("--installed", action="store_true",
                        help="use the same Debian plus fixture PEM file on both paths")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--compare-shares", action="store_true",
                            help="include original and single-computation ClientHello controls")
    comparison.add_argument("--compare-verification", action="store_true",
                            help="include the original verified leaf and key extraction path")
    opts = parser.parse_args()
    if not __debug__ or opts.count < 1:
        raise SystemExit("Benchmarks require assertions and positive --count")
    print(platform.platform(), platform.python_version(), ssl.OPENSSL_VERSION, flush=True)
    controls = {}
    if opts.compare_shares:
        for name in ("upstream", "single"):
            controls[name] = build(opts.profile, "bench_worker", costs=opts.costs, control=name)
    if opts.compare_verification:
        controls["reparse"] = build(opts.profile, "bench_worker", costs=opts.costs, control="reparse")
    binary = build(opts.profile, "bench_worker", costs=opts.costs)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        installed_roots = 0
        if opts.installed:
            from distro import package
            files, _, pem = package()
            installed_roots = len(files) + 1
            trust = directory / "trust"
            trust.mkdir()
            snapshot = trust / "ca-certificates.crt"
            snapshot.write_bytes(pem + (directory / "ca.pem").read_bytes())
            print(f"identical installed CA file, {installed_roots} entries, {snapshot.stat().st_size} bytes")
        for setting in (["default", "off", "on"] if opts.nodelay == "all" else [opts.nodelay]):
            paired(binary, directory, opts.count, "3B", FIXED, setting, opts.costs, controls, installed_roots)
            paired(binary, directory, opts.count, "64KiB", LARGE, setting, opts.costs, controls, installed_roots)
        if opts.costs and not opts.installed:
            storage(opts.profile, directory)


if __name__ == "__main__":
    main()
