"""Trace the signed DD queue with a single unambiguous four-worker lane."""
import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import select
from statistics import median
import struct
import tempfile
from time import perf_counter_ns

from baseline import baseline
from bench import process_cpu
from distro import package
from managed import Controller, issuer, post, publish, sign, retired
from native import build
from peer import context
from persistent import connect
from reference import URL, certificates
from slots import read, words, worker_pids

LIMIT = 61440
REJECT = b'{"error":"result exceeds queue limit"}'


def trace(directory):
    # Add no bytes to either DD queue. The single active worker emits
    # one diagnostic frame on stderr. The owner uses the control pipe.
    def edit(name, pairs):
        path = directory/(name+".goose")
        text = path.read_text()
        for before, after in pairs:
            if text.count(before) != 1:
                raise ValueError((name, before))
            text = text.replace(before, after)
        path.write_text(text)

    edit("worker_entry", [
        ("import std;", "import std;\nimport os;\nvar json_begin: i64 = 0;"),
        ('    out.append("{\\"status\\":");', '    json_begin = clock_ns();\n    out.append("{\\"status\\":");'),
    ])
    edit("slots", [
        ("var transfer_seq:", "var sent_at: i64 = 0;\nvar transfer_seq:"),
        ("    if !qput(task)", "    sent_at = clock_ns();\n    if !qput(task)"),
        ("        let task = qget<Transfer>();", """        let task = qget<Transfer>();
        let picked = clock_ns();
        json_begin = 0;"""),
        ("        bound_result(done);", """        bound_result(done);
        let encoded = clock_ns();"""),
        ("        assert(qput(done));\n        dd_notify();", """        let publishing = clock_ns();
        assert(qput(done));
        let published = clock_ns();
        dd_notify();
        let notified = clock_ns();
        if task.realm == 7 {
            var metrics: u8[>..] = [];
            for value in [task.serial,picked,json_begin,encoded,publishing,published,notified] {
                binary::write_u64le(metrics,value as u64);
            }
            write_stderr(metrics[..]);
        }"""),
    ])
    edit("pump", [
        ("import std;", "import std;\nimport os;\nvar collected: i64 = 0;"),
        ("        let active = resolve_transfer(result, reply);",
         "        collected = clock_ns();\n        let active = resolve_transfer(result, reply);"),
    ])
    edit("dd_managed", [
        ("    while !pump_one(reply) {", """    var woke: i64 = 0;
    while !pump_one(reply) {
        if transfer_count == 4 { write_stdout("w"); flush_stdout(); }"""),
        ("        assert(linux::drain(", "        woke = clock_ns();\n        assert(linux::drain("),
        ("    reply.append(delivery[..]);", """    let delivered = clock_ns();
    reply.append(delivery[..]);
    for stamp in [sent_at,woke,collected,delivered] { binary::write_u64le(reply,stamp as u64); }"""),
    ])


def metrics(ctrl, seq):
    sent, woke, collected, delivered = struct.unpack("<4Q", read(ctrl.pipe, 32))
    assert select.select([ctrl.proc.stderr], [], [], 5)[0]
    serial, picked, begin, encoded, publishing, published, notified = struct.unpack(
        "<7Q", ctrl.proc.stderr.read(56))
    assert serial == seq and sent <= picked < begin <= encoded <= publishing <= published <= notified
    assert published <= woke <= collected <= delivered
    return (picked-sent, encoded-begin, published-publishing, notified-published,
            woke-published, collected-woke, delivered-collected)


def fixture(n, keep, target=None):
    data = (bytes(range(256))*((n+255)//256))[:n]
    fields = [["Content-Length", str(n)], ["X-Check", 'a"b\\c']]
    if not keep:
        fields.append(["Connection", "close"])
    def oracle():
        return json.dumps(dict(status=200, url=URL, headers=fields,
                               body_b64=base64.b64encode(data).decode()), separators=(",", ":")).encode()
    if target is not None:
        fields[1][1] += "x" * (target - len(oracle()))
        assert len(oracle()) == target
    wire = b"HTTP/1.1 200 OK\r\n" + b"".join(f"{k}: {v}\r\n".encode() for k,v in fields) + b"\r\n" + data
    exact = oracle()
    return wire, exact if len(exact) <= LIMIT else REJECT


class Lane:
    def __init__(self, stack, directory, binary, public, signed):
        ctrl = self.ctrl = Controller(stack, binary, directory, public)
        ctrl.advance(10, signed)
        self.lane = self.peer = None
        self.ctx = context(directory)
        self.ctx.set_ecdh_curve("X25519")
        self.names = []
        self.ctx.set_servername_callback(lambda conn, name, ctx: self.names.append(name))
        # Reserve the other three lanes with real, unfinished handshakes.
        # The active lane alone can own this connection's receipt.
        for _ in range(3):
            ctrl.submit(9)
            stack.enter_context(ctrl.sock.accept()[0])
        ctrl.pids = worker_pids(binary, ctrl.proc.pid)
        self.clocks = [ctrl.proc.pid, *ctrl.pids]

    def exchange(self, wire, expected, keep, costs):
        ctrl = self.ctrl
        cpu = sum(map(process_cpu, self.clocks))
        start = perf_counter_ns()
        seq = ctrl.submit()
        if self.peer is None:
            self.peer = connect(ctrl.sock, self.ctx)
        post(self.peer)
        # Arm DD's own wait instead of waiting in Python for a notification.
        ctrl.pipe.sendall(b"f\0\0")
        if costs:
            assert read(ctrl.pipe, 1) == b"w"
        self.peer.sendall(wire)
        serial, realm, slot, lane, size = words(ctrl.pipe, 5)
        assert serial == seq and ctrl.pending.pop(seq) == realm == 7 and slot == 3
        assert lane < 4 and self.lane in (None, lane)
        self.lane = lane
        assert size <= LIMIT
        actual = read(ctrl.pipe, size)
        assert actual == expected, (size, len(expected), actual[:180], expected[:180])
        detail = metrics(ctrl, seq) if costs else ()
        assert words(ctrl.pipe, 1) == (3,)
        wall = perf_counter_ns() - start
        cpu = sum(map(process_cpu, self.clocks)) - cpu
        if not keep:
            retired(self.peer)
            self.peer = None
        ctrl.quiet()
        return (wall, cpu, *detail)

    def stop(self, count, keep):
        assert self.names == ["fixture.test"] * (1 if keep else count+1)
        self.ctrl.stop()
        if self.peer:
            retired(self.peer)


def paired(directory, binaries, public, signed, n, keep, count, costs):
    wire, expected = fixture(n, keep)
    assert not keep or expected != REJECT
    rows = {key: [] for key in binaries}
    with ExitStack() as stack:
        arms = {key: Lane(stack, directory, path, public, signed) for key, path in binaries.items()}
        for i in range(count+1):
            for key in list(arms)[::(-1 if i % 2 else 1)]:
                row = arms[key].exchange(wire, expected, keep, costs)
                if i:
                    rows[key].append(row)
        for arm in arms.values():
            arm.stop(count, keep)
    labels = ["wall", "cpu"]
    if costs:
        labels += ["submit", "serialize", "qput", "signal", "wake", "drain_fetch", "deliver"]
    if "before" in rows:
        for index, label in enumerate(labels):
            savings = [a[index]-b[index] for a,b in zip(rows["before"], rows["goose"], strict=True)]
            print("before-minus-goose", label, f"median_us={median(savings)/1e3:.2f}",
                  f"positive={sum(v>0 for v in savings)}/{count}")
    for key, samples in rows.items():
        print("queue_us", key, "reuse" if keep else "fresh", n, len(expected), count,
              *(f"{k}={median(col)/1e3:.2f}" for k,col in zip(labels, zip(*samples), strict=True)), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["fast", "release"])
    parser.add_argument("--count", type=int, default=12)
    parser.add_argument("--costs", action="store_true")
    parser.add_argument("--compare-baseline", action="store_true")
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.count <= 32:
        raise SystemExit("assertions and 1..32 samples required")
    if args.compare_baseline and (args.profile != "release" or args.count % 2):
        parser.error("compare with release and an even count")
    binaries = {"goose": build(args.profile, "dd_managed", costs=args.costs)}
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        if args.compare_baseline and args.costs:
            binaries["before"] = build("release", "dd_managed", costs=True, control="original-json")
        elif args.compare_baseline:
            binaries["before"] = baseline(
                directory/"control", "510e11422247a8b7cc86b4ce7a32fc9f525119b7",
                "448e91a7f01c92edec1fad3db048b9f1649cb6b5ec05e8f3606fd9500719edcc", "dd_managed")
        certificates(directory)
        key, public = issuer(directory, "signing.key")
        signed = sign(key, package()[2] + (directory/"ca.pem").read_bytes(), 10)
        publish(directory, signed)
        # All three padding cases with escaped fields. Even on a persistent
        # response, a rejected completion must retire the parked socket.
        for key, binary in binaries.items():
            with ExitStack() as stack:
                arm = Lane(stack, directory, binary, public, signed)
                for n in (0, 45898, 45899, 45900):
                    if n:
                        arm.exchange(*fixture(n, True, LIMIT), True, args.costs)
                        arm.exchange(*fixture(n, True, LIMIT + 1), False, args.costs)
                    else:
                        arm.exchange(*fixture(0, False), False, args.costs)
                arm.stop(3, False)
                print("ok", key, "empty, exact queue limit, one over, all padding and retirement", flush=True)
        for n, keep in [(32768, False), (32768, True), (262144, False)]:
            paired(directory, binaries, public, signed, n, keep, args.count, args.costs)


if __name__ == "__main__":
    main()
