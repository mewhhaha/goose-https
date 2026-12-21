"""Matched fresh and persistent connections. Full verification on every handshake."""
import argparse
from contextlib import ExitStack
from itertools import permutations
from hashlib import sha256
import math
from pathlib import Path
import select
import socket
import statistics
import struct
import tempfile
from time import perf_counter_ns

from bench import LARGE, PACKET, endpoint, process_cpu, read_exact, resources
from distro import package
from instrument import (FRAME, TIMES, COUNTS, B15_FRAME, B15_COUNTS, B17_FRAME,
                        B18_FRAME, B18_TIMES, PRIOR_TIMES, check_record_paths)
from instrument import PUBLIC_FRAME, PUBLIC_TIMES, DRIVER, DRIVER_FRAME, TLS_FRAME, TLS_TIMES
import handshake_costs
from b17 import B17, B18, B19, B20, B45, B46, B47, BUILDS
from baseline import baseline
from hotspots import driver_summary, work_summary
from native import BUILD, build
from peer import closed, context, listener
from reference import FIXED, URL, build_reference, certificates
from stage import DD
from test import REQUEST


def connect(sock, ctx):
    raw, _ = sock.accept()
    raw.settimeout(5)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    peer = ctx.wrap_socket(raw, server_side=True)
    assert peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 1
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


def result(channel, reply, costs, fresh, first, records, *, historical, b17=False, b18=False, host_match=False,
           public_verify=False, driver_costs=False, tls_costs=False):
    status, u, h, b = struct.unpack("<4I", read_exact(channel, 16))
    assert status == 200 and u == len(URL) and h <= 65536 and b <= 65536
    assert read_exact(channel, u) == URL.encode()
    headers = read_exact(channel, h)
    raw, body = reply.split(b"\r\n\r\n", 1)
    assert headers in (raw + b"\r\n\r\n", raw.split(b"\r\n", 1)[1] + b"\r\n")
    assert read_exact(channel, b) == body
    if costs:
        frame, counts = (B15_FRAME, B15_COUNTS) if historical else (FRAME, COUNTS)
        times = PRIOR_TIMES if historical or b17 else TIMES
        if b17:
            frame = B17_FRAME
        elif b18:
            frame, times = B18_FRAME, B18_TIMES
        if public_verify:
            frame, times = PUBLIC_FRAME, PUBLIC_TIMES
        if driver_costs:
            assert not (historical or b17 or b18 or public_verify)
            times, frame = TIMES + DRIVER, DRIVER_FRAME
            if tls_costs:
                times, frame = TLS_TIMES, TLS_FRAME
        values = frame.unpack(read_exact(channel, frame.size))
        d = dict(zip(times + counts, values, strict=True))
        if not historical and not b17:
            if b18:
                assert d["open_ctr"] > 0 and d["open_tag"] > 0
                assert d["open_ctr"] + d["open_tag"] <= d["open_aead"]
            else:
                fused = d["open_hw"] > 0 and d["open_ctr"] == 0 and d["open_tag"] == 0 and d["open_hw"] <= d["open_aead"]
                split = d["open_hw"] == 0 and d["open_ctr"] > 0 and d["open_tag"] > 0 and d["open_ctr"] + d["open_tag"] <= d["open_aead"]
                assert fused or split, d
        if not historical:
            check_record_paths(d)
            if not fresh:
                # The peer emits no TLS padding or post-handshake control
                # records here. Each application record adds 5 + 1 + 16.
                assert d["direct_bytes"] + d["staged_bytes"] == len(reply) + 22 * records
                assert d["direct_records"] <= records
        assert d["ca_checks"] == d["cv_checks"] == int(fresh), d
        # Current candidate retains the verified peer leaf and checks a single
        # 1-hop root without redundant path re-parses (2 parses per fresh handshake);
        # historical controls re-parse leaf/root 5 times per fresh handshake.
        fresh_parses = 5 if (historical or b17 or b18) else 2
        assert d["cert_parses"] == 149 * first + fresh_parses * fresh, d
        assert (d["hello"] > 0) == fresh and d["trust_read"] > 0
        if public_verify:
            for phase in ("ca", "cv"):
                assert (d[phase+"_joint_mul"] > 0) == fresh
                assert d[phase+"_generator_mul"] == d[phase+"_peer_mul"] == 0
        if host_match:
            assert (d["trust_match"] > 0) == (not first)
            assert (d["trust_fill"] > 0) == (d["trust_io"] > 0) == first
        else:
            assert min(d[k] for k in ("trust_fill","trust_io","trust_match")) > 0
        assert d["app_records"] == records and d["app_bytes"] == len(reply)
        assert d["body_bytes"] == b and d["opens"] >= records
        assert d["polls"] >= d["socket_reads"] > 0
        assert d["http_feed"] >= d["body_copy"] > 0 and d["open_aead"] > 0
        assert (d["http_reset"] > 0) == (not fresh)
        d["framing"] = d["http_feed"] - d["body_copy"]
        return d


def paired(directory, binary, keep, count, reply, costs, record_size, before, *,
           revision=None, rotation=0, driver_costs=False, tls_costs=False, aead_mode=None):
    # B7 used one sendall, which OpenSSL splits into 16 KiB TLS records.
    # B13 optionally forces smaller record cuts on both clients.
    size = record_size or 16384
    expected_records = (len(reply) + size - 1) // size
    with ExitStack() as stack:
        cancel, signal = socket.socketpair()
        stack.enter_context(cancel)
        stack.enter_context(signal)
        trust = directory / "trust"
        sockets, names, peers, workers, clocks, fds = {}, {}, {}, {}, {}, {}
        arms = {"goose": binary, "curl": None}
        if before:
            arms["before"] = before
        orders = list(permutations(arms))
        first_request = {}
        cpu = {name: [] for name in arms}
        peak_kib = {name: [] for name in arms}
        trace = {name: [] for name, executable in arms.items() if executable}
        fragments = ([reply[i:i+size] for i in range(0, len(reply), size)]
                     if record_size else [reply])
        for name, executable in arms.items():
            sock = sockets[name] = stack.enter_context(listener())
            port = str(sock.getsockname()[1])
            command = ([executable, "--allow-files", trust, "--", trust, "-", "-", port, "5000",
                        str(cancel.fileno()), "goose-installed", "on", "keep" if keep else "fresh"]
                       if executable else [DD / "transport", port, trust / "ca-certificates.crt",
                                                "keep" if keep else "cache", "on"])
            workers[name] = stack.enter_context(endpoint(name, command, cancel, count+1))
            names[name], clocks[name], fds[name] = [], [], []
        ctx = context(directory)
        ctx.set_ecdh_curve("X25519")
        # Report the first checked request separately. All measured requests
        # use the same processes and CA file. Only the connection policy varies.
        for i in range(count + 1):
            # Restore B7's Goose-first warm-up and curl-first timed pair.
            order = orders[i % 2] if not record_size and not before else orders[(i-1) % len(orders)]
            if revision:
                # Balance the first requests over rounds as well as warm transfers.
                order = orders[(rotation+i) % len(orders)]
            for name in order:
                sock = sockets[name]
                channel, pid = workers[name]
                ticks = process_cpu(pid)
                start = perf_counter_ns()
                channel.sendall(PACKET)
                fresh = not keep or i == 0
                if fresh:
                    ctx.set_servername_callback(lambda conn, server, ctx: names[name].append(server))
                    peers[name] = connect(sock, ctx)
                peer = peers[name]
                request(peer, keep)
                for fragment in fragments:
                    peer.sendall(fragment)
                data = result(channel, reply, name in trace and costs, fresh, i == 0, expected_records,
                              historical=name == "before" and not revision,
                              b17=name == "before" and revision == B17,
                              b18=name == "before" and revision in (B18, B19, B20),
                              host_match=name == "goose" or revision in (B19, B20, B45, B46, B47),
                              public_verify=name == "goose" and revision == B19,
                              driver_costs=name == "goose" and driver_costs,
                              tls_costs=name == "goose" and tls_costs)
                end = perf_counter_ns()
                cpu_ms = (process_cpu(pid) - ticks)/1e6
                if not i:
                    first_request[name] = ((end-start)/1e6, cpu_ms)
                if i:
                    cpu[name].append(cpu_ms)
                    if data:
                        trace[name].append(data)
                if not keep:
                    closed(peer)
                    peer.close()
                if i:
                    clocks[name].append((end - start) / 1e6)
                descriptors, high, _, _ = resources(pid)
                fds[name].append(descriptors)
                peak_kib[name].append(high)
                assert not select.select([sock], [], [], 0)[0], "unexpected extra connection"
        for name in workers:
            assert names[name] == ["fixture.test"] * (1 if keep else count + 1)
            if name != "curl":
                assert len(set(fds[name])) == 1
            times = sorted(clocks[name])
            if revision:
                wall, used = first_request[name]
                print("first", name, "reused" if keep else "fresh", "3B" if reply == FIXED else "64KiB",
                      f"ms={wall:.4f} cpu_ms={used:.4f} peak_kib={peak_kib[name][0]}")
            print(name, "reused" if keep else "fresh", "3B" if reply == FIXED else "64KiB",
                  f"n={count} handshakes_including_warmup={len(names[name])}",
                  f"median={statistics.median(times):.3f}ms p95={times[math.ceil(.95*count)-1]:.3f}ms",
                  f"records={expected_records} cpu_ms={statistics.median(cpu[name]):.4f}",
                  f"cpu_p95_ms={sorted(cpu[name])[math.ceil(.95*count)-1]:.4f}",
                  f"fds={min(fds[name])}..{max(fds[name])}",
                  f"peak_kib_warmup_to_last={peak_kib[name][0]}..{peak_kib[name][-1]}", flush=True)
        if before:
            for key, values in (("wall", clocks), ("cpu", cpu)):
                delta = [a-b for a,b in zip(values["before"], values["goose"], strict=True)]
                print(key, "before-minus-goose", f"median_ms={statistics.median(delta):.4f}",
                      f"positive={sum(x>0 for x in delta)}/{len(delta)}")
        if costs:
            keys = ("trust_read", "trust_fill", "trust_io", "trust_match", "start", "hello", "shared",
                    "chain", "chain_sig", "cert_verify", "ca_generator_mul", "ca_peer_mul",
                    "cv_generator_mul", "cv_peer_mul", "http_reset", "content_setup", "reader_setup", "socket_setup",
                    "poll_setup", "poll", "io", "body_feed", "receive_copy", "stage_copy", "record_copy",
                    "plain_copy", "app_copy", "body_copy", "framing", "content", "open_aead", "to_reply")
            for name, rows in trace.items():
                assert len(rows) == count
                if name == "goose" or (name == "before" and revision in (B45, B46, B47)):
                    modes = {r["open_hw"] > 0 for r in rows}
                    assert len(modes) == 1, "mixed fused/split AEAD modes in cell"
                    mode = next(iter(modes))
                    if aead_mode is not None:
                        if name not in aead_mode:
                            aead_mode[name] = mode
                        else:
                            assert aead_mode[name] == mode, "mixed fused/split AEAD modes across report"
                spans = (keys if name == "before" and revision not in (B18, B19, B20, B45, B46, B47)
                         else keys + ("open_tag", "open_ctr") if name == "before" and revision not in (B45, B46, B47)
                         else keys + ("open_tag", "open_ctr", "open_hw"))
                if name == "goose" and driver_costs:
                    print(name, "driver_us", *driver_summary(rows, clocks[name], keep))
                    if tls_costs:
                        print(name, "tls_us", *handshake_costs.summary(rows, keep))
                if name == "goose" and revision == B19:
                    spans = tuple(k for k in spans if not k.endswith("_mul")) + ("ca_joint_mul", "cv_joint_mul")
                print(name, "median_us", *(f"{k}={statistics.median(r[k] for r in rows)/1e3:.3f}" for k in spans))
                counts = B15_COUNTS if name == "before" and not revision else COUNTS
                print(name, "counts", *(f"{k}={statistics.median(r[k] for r in rows)}" for k in counts))
                if revision:
                    print(name, "work_us", *work_summary(rows, clocks[name]))
            if before:
                for key in ("content_setup", "content", "trust_match", "trust_read", "receive_copy", "stage_copy", "body_feed", "open_aead"):
                    delta = [(a[key]-b[key])/1e3 for a,b in zip(trace["before"], trace["goose"], strict=True)]
                    print(key, "before-minus-goose", f"median_us={statistics.median(delta):.3f}",
                          f"positive={sum(x>0 for x in delta)}/{count}")
    if keep:
        for peer in peers.values():
            closed(peer)
            peer.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=("fast", "release"))
    parser.add_argument("--count", type=int, default=30)
    parser.add_argument("--costs", action="store_true")
    parser.add_argument("--tls-costs", action="store_true",
                        help="include TLS setup and cleanup with the B20 driver clocks")
    parser.add_argument("--driver-costs", action="store_true",
                        help="include worker boundary clocks on the selected B20 comparison")
    parser.add_argument("--rounds", type=int, default=1)
    cuts = parser.add_mutually_exclusive_group()
    cuts.add_argument("--record-size", type=int, choices=(256, 1024, 4096, 16384), default=16384)
    cuts.add_argument("--published", action="store_true", help="B7 server sends each response in one call")
    parser.add_argument("--borrow-records", action="store_true",
                        help="B16 rejected staging experiment, benchmark workers only")
    controls = parser.add_mutually_exclusive_group()
    controls.add_argument("--compare-baseline", action="store_true")
    controls.add_argument("--compare-snapshot", action="store_true", help="also measure e8c98dd on each pair")
    controls.add_argument("--compare-b15", action="store_true", help="also measure acaff70 on each pair")
    controls.add_argument("--compare-routed", dest="revision", action="store_const", const=B17,
                          help="B17 paired a143788 and independent stock")
    controls.add_argument("--compare-b18", dest="revision", action="store_const", const=B18,
                          help="paired 63274a2 and independent stock")
    controls.add_argument("--compare-p256", dest="revision", action="store_const", const=B19,
                          help="evaluate P-256 0.9.5 against be2e630 and independent stock")
    controls.add_argument("--compare-b20", dest="revision", action="store_const", const=B20,
                          help="paired default 85f34d2 and independent stock")
    controls.add_argument("--compare-b45", dest="revision", action="store_const", const=B45,
                          help="paired goosew v2026.6-11 / wtime v0.18.4 control e5e40fe and independent stock")
    controls.add_argument("--compare-b46", dest="revision", action="store_const", const=B46,
                          help="paired goosew v2026.6-13 / wtime v0.18.21 control 339768f and independent stock")
    controls.add_argument("--compare-b47", dest="revision", action="store_const", const=B47,
                          help="paired goosew v2026.6-13 / wtime v0.18.21 shipping control 6c5ffab and independent stock")
    opts = parser.parse_args()
    if opts.tls_costs and not opts.driver_costs:
        parser.error("--tls-costs requires --driver-costs")
    if opts.driver_costs and (opts.revision not in (B20, B45, B46, B47) or not opts.costs or opts.count != 6 or opts.rounds != 3):
        parser.error("--driver-costs needs --published --compare-b20/--compare-b45/--compare-b46/--compare-b47 --costs --count 6 --rounds 3")
    if opts.revision and (opts.count % 6 or not opts.published or opts.borrow_records):
        parser.error("routed comparison needs --published, a multiple of six samples and no borrow experiment")
    if opts.compare_baseline and (opts.costs or opts.profile != "release" or opts.count % 6):
        parser.error("baseline requires uninstrumented release and a multiple of six samples")
    if (opts.compare_snapshot or opts.compare_b15) and (opts.profile != "release" or opts.count % 6):
        parser.error("snapshot comparison requires release and a multiple of six samples")
    if opts.rounds < 1:
        parser.error("expected a positive number of rounds")
    if not __debug__ or not 1 <= opts.count <= 63:
        raise SystemExit("Use assertions and 1..63 samples per lease")
    control = "borrow" if opts.borrow_records else None
    binary = build(opts.profile, "bench_worker", costs=opts.costs, control=control,
                   public_verify=opts.revision == B19, driver_costs=opts.driver_costs, tls_costs=opts.tls_costs)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir=BUILD) as work:
        before = None
        revision = opts.revision
        if revision:
            digest = BUILDS[revision][opts.profile, opts.costs]
            before = baseline(Path(work), revision, digest, profile=opts.profile, costs=opts.costs)
            print("profile", opts.profile, "control", revision, digest, "candidate", sha256(binary.read_bytes()).hexdigest(),
                  "curl", sha256((DD/"transport").read_bytes()).hexdigest(), flush=True)
        elif not (opts.compare_baseline or opts.compare_snapshot or opts.compare_b15):
            print("profile", opts.profile, "candidate", sha256(binary.read_bytes()).hexdigest(),
                  "curl", sha256((DD/"transport").read_bytes()).hexdigest(), flush=True)
        if opts.compare_baseline:
            before = baseline(Path(work), "002cceb8a5468b3eecbdade430180f5a60984223",
                              "4c364f44d11970be9087de1e15e55e22337bda289758756556ab4cba5e11d719")
        if opts.compare_snapshot:
            digest = ("beac5ac4312894ed8f0e288535ed6edec306fc5220ad000dbb9da0b1175ad095" if opts.costs else
                      "b5bab3a99c21491d2eb7b1e49832c93005e9a5c3c03a44bf8c3550154daf3957")
            before = baseline(Path(work), "e8c98dded14feb73b0f8314c13ff5712625bb3d7", digest, costs=opts.costs)
        if opts.compare_b15:
            digest = ("3e612dfcdcc728e4825f66701e60a486bacc75811cf58805d43a119fcedfcf90" if opts.costs else
                      "7ae82d7da74e7c54f30f5e278e9929294945f5080d72aab86309e598ec6b6071")
            before = baseline(Path(work), "acaff70e0c7ec9f0b9093646afa70e412ad7cbbf", digest, costs=opts.costs)
        directory = Path(tmp)
        certificates(directory)
        trust = directory / "trust"
        trust.mkdir()
        (trust / "ca-certificates.crt").write_bytes(package()[2] + (directory / "ca.pem").read_bytes())
        aead_mode = {}
        for index in range(opts.rounds):
            print(f"round={index+1} published={opts.published} instrumented={opts.costs} borrow={opts.borrow_records}", flush=True)
            for reply in (FIXED, LARGE):
                for keep in (False, True):
                    paired(directory, binary, keep, opts.count, reply, opts.costs,
                           None if opts.published else opts.record_size, before,
                           revision=revision, rotation=index, driver_costs=opts.driver_costs,
                           tls_costs=opts.tls_costs, aead_mode=aead_mode)


if __name__ == "__main__":
    main()
