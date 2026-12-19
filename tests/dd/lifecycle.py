"""D11. DD public poll loop with restored routes, signed epochs and real HTTPS."""
import argparse
import base64
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import http.client
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zlib

from managed import connect, context, issuer, post, retired, sign
from peer import listener
from reference import certificates, build_reference, FIXED, GZIP
from wire import capture, receive
from restart import Policy, Supervisor, durable, provision
from server_build import BUILD, shared, outbound, integrate, compile_server
from native import build
import live
from live import reset


@dataclass
class Stats:
    served: int
    started: int
    emitted: int
    timers: int
    waits: int
    parallel: int
    cancelled: int
    peak: int
    parts: int
    max_part: int
    full: int
    stopped: int
    finished: int
    blocked: int
    short_writes: int
    coded_frames: int
    coded_stopped: int
    revoked_streams: int
    short_posts: int
    cancelled_writes: int


def terminate(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGKILL)


def check_completion(owner, cancellations, native):
    """One private counter shared by exactly the eight long-lived workers."""
    def counters(pid):
        result = {}
        for path in (Path("/proc")/str(pid)/"fdinfo").iterdir():
            try:
                fields = dict(line.split(":", 1) for line in path.read_text().splitlines())
            except FileNotFoundError:
                continue
            if "eventfd-id" in fields:
                assert int(fields["eventfd-semaphore"]) == 0
                result[int(path.name)] = (int(fields["eventfd-id"]), int(fields["flags"], 8))
        return result

    local = counters(os.getpid())
    parent = counters(owner)
    fd, = parent.keys() - set(cancellations)
    event, flags = parent[fd]
    assert flags & os.O_CLOEXEC and flags & os.O_NONBLOCK
    assert event not in {v[0] for v in local.values()}
    assert len({v[0] for v in parent.values()}) == 17
    assert all(parent[c][0] == local[c][0] for c in cancellations)
    children = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            stat = (proc/"stat").read_text().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if int(stat[1]) == owner:
            children.append(proc.name)
    # Synchronous route validation starts before init_fetches. It must
    # never publish to the event loop or inherit its counter.
    # Native template preparation joins that lane before public startup.
    assert len(children) == (8 if native else 9), children
    groups = [counters(pid) for pid in children]
    early = {c: parent[c] for c in cancellations}
    assert groups.count(early) == int(not native) and groups.count(parent) == 8, groups
    return [Path("/proc")/pid for pid in children]


class Server:
    def __init__(self, stack, binary, grant, key, floor, observed, image, *, native, budget=4500):
        self.native = native
        self.image = image
        self.sock = stack.enter_context(listener())
        events = []
        for _ in range(16):
            fd = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
            stack.callback(os.close, fd)
            events.append(fd)
        self.stack = stack
        self.cancellations = events
        self.grant = grant
        self.floor = floor
        self.observed = observed
        self.key = key
        self.binary = binary
        self.budget = budget
        self.trace = None

    def advance(self, epoch, artifact, *, interrupt=False, reject=False):
        assert epoch == self.floor
        # Successful launches are owned by the direct AOT watchdog.
        # Deliberately invalid preflight probes cannot get a grant.
        if self.supervisor is None:
            assert interrupt or reject
            self.supervisor = self.stack.enter_context(subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            self.stack.callback(lambda: self.supervisor.kill() if self.supervisor.poll() is None else None)
        header = struct.pack("<q", self.observed)+hashlib.sha256(artifact).digest()
        header += hashlib.sha256(self.image).digest()
        args = [self.binary, "--allow-files", ".", "--", ".", str(epoch), self.key,
                str(self.sock.getsockname()[1]), str(self.budget), base64.b64encode(header).decode(),
                "goose-managed", *map(str, self.cancellations)]
        with os.fdopen(os.dup(self.supervisor.stdout.fileno()), "rb") as child:
            self.proc = self.stack.enter_context(subprocess.Popen(
                args, cwd=self.grant, stdin=child, stdout=subprocess.PIPE, stderr=self.trace, pass_fds=self.cancellations,
                start_new_session=True))
        self.stack.callback(terminate, self.proc)
        if interrupt:
            self.supervisor.kill()
            assert self.supervisor.wait(timeout=5) == -signal.SIGKILL
        assert select.select([self.proc.stdout], [], [], 30)[0], "no ready event"
        line = self.proc.stdout.readline()
        if reject or interrupt:
            assert not line and self.proc.wait(timeout=8) == 2, (line, self.proc.poll())
            assert not select.select([self.sock], [], [], 0)[0]
            return
        assert line, ("startup failed", self.proc.wait(timeout=5))
        self.workers = check_completion(self.proc.pid, self.cancellations, self.native)
        self.port, size = map(int, line.split())
        assert 65536 < size <= 4*48*49152
        assert self.image == (self.grant/"control.db").read_bytes()

    def stop(self):
        if self.supervisor.poll() is None:
            self.supervisor.stdin.close()
            assert self.supervisor.wait(timeout=4) == 0
        assert self.proc.wait(timeout=12) == 0
        assert not any(p.exists() for p in self.workers)
        self.stats = Stats(*map(int, self.proc.stdout.read().split()))
        assert self.stats.max_part <= 65536 and self.stats.peak <= 65536
        assert self.image == (self.grant/"control.db").read_bytes()
        assert not select.select([self.sock], [], [], 0)[0], "extra upstream connect"
        print("joined", self.stats, flush=True)


def relay(ev, server, root, slow=False):
    sock = ev.request(server.port, "relay", body=b"a\0b", slow=slow)
    peer = connect(server.sock, context(root))
    post(peer)
    return sock, peer


def incomplete(reply):
    try:
        reply.read()
    except http.client.IncompleteRead:
        return
    raise AssertionError("unexpected successful terminator")


def chunks(data):
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"


def streams(ev, server, root):
    assert ev.read(server.port, "ok") == b"second-version"
    ev.read(server.port, "relay", 404, host="internal.example.com", body=b"x")
    ev.read(server.port, "relay", 404, host="unknown.example.com", body=b"x")
    assert not select.select([server.sock], [], [], 0)[0]
    sock, peer = relay(ev, server, root)
    with sock, peer:
        peer.sendall(CHUNKED + chunks(ev.FIRST))
        with ev.response(sock) as reply:
            assert reply.chunked and reply.read(len(ev.FIRST)) == ev.FIRST
            # The upstream has not even sent the tail yet. Exercise a
            # restored Scriptw guest and the shared codec pool concurrently.
            with ev.request(server.port, "stream", "gzip") as s, ev.response(s) as guest:
                assert guest.chunked and guest.getheader("Content-Encoding") == "gzip"
                assert zlib.decompress(guest.read(), 31) == ev.FIRST + ev.TAIL
            data = ev.BLOCK * 12
            peer.sendall(chunks(data) + b"0\r\n\r\n")
            assert reply.read() == data
    sock, peer = relay(ev, server, root)
    with sock, peer:
        peer.sendall(CHUNKED + chunks(b"prefix"))
        with ev.response(sock) as reply:
            assert reply.read(6) == b"prefix"
            peer.sendall(b"invalid\r\n")
            incomplete(reply)
    sock, peer = relay(ev, server, root)
    with sock, peer:
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\n\r\n")
        with ev.response(sock, 500) as reply:
            assert b"upstream failed" in reply.read()
    sock, peer = relay(ev, server, root)
    with sock, peer:
        peer.sendall(GZIP)
        with ev.response(sock, 500) as reply:
            assert b"upstream failed" in reply.read()
    print("ok restored route, concurrent gzip guest, incremental 384 KiB HTTPS, malformed tail, bound")


def stop_cases(ev, server, root):
    sock, peer = relay(ev, server, root, slow=True)
    peer.sendall(CHUNKED + chunks(ev.BLOCK * 10))
    with ev.response(sock) as reply:
        assert reply.read(1) == ev.BLOCK[:1]
        time.sleep(.15)
        assert ev.read(server.port, "ok") == b"second-version"
        reset(sock)
    # The peer can have unread encrypted records when the relay cancels.
    retired(peer)
    sock, peer = relay(ev, server, root)
    with sock:
        peer.sendall(CHUNKED + chunks(b"a"))
        with ev.response(sock) as reply:
            assert reply.read(1) == b"a"
            incomplete(reply)
    retired(peer)
    print("ok downstream reset, upstream stall deadline and continued service")


def saturation(ev, server, root, stack):
    # Park an actual compressed producer and its receiver across control
    # loss. The remaining Scriptw lane can still serve a direct gzip stream.
    _, reply, peer, origin = live.prefix(stack, ev, server, root, "gzip")
    old = [(peer, reply)]
    for _ in range(3):
        sock, peer = relay(ev, server, root)
        stack.enter_context(sock)
        peer.sendall(CHUNKED + chunks(b"a"))
        resp = stack.enter_context(ev.response(sock))
        assert resp.read(1) == b"a"
        old.append((peer, resp))
    for i in range(12):
        path = "relay-coded" if i % 2 else "relay"
        stack.enter_context(ev.request(server.port, path, body=b"a\0b"))
    ev.read(server.port, "relay", 503, body=b"a\0b")
    return old, origin


def fenced_servers(ev, binary, writer, root, launch, current, rotated):
    """Same public DD lifecycle on two independent supervisor directories."""
    from fencing import PARTITION_MS, joined, race, recover, replica

    key, public = issuer(root, "third.key")
    next_policy = Policy(12, public, sign(key, (root/"ca.pem").read_bytes(), 12))
    with ExitStack() as stack:
        one = root/"one"
        one.mkdir()
        services = provision(stack, one, current)
        a = Supervisor(stack, one, writer, binary, services, controller=launch)
        b = replica(stack, root/"two", writer, binary, services, controller=launch)
        ticket = race(a, b, current)
        server = b.running
        assert ev.read(server.port, "ok") == b"second-version"
        old, origin = saturation(ev, server, root, stack)
        recover(a)
        start = time.monotonic()
        services.approve(rotated)
        joined(b, start, "public rotation")
        for peer, partial in old:
            retired(peer)
            incomplete(partial)
        assert live.remaining(origin) < len(ev.BLOCK)*8
        assert not a.activate(rotated)
        b.drain()
        assert server.stats.full == 16 and server.stats.finished == 16
        assert server.stats.stopped >= 16
        assert not b.launch(current, ticket)
        print("ok stale public claimant, saturated rotation and joined release")

        def partial_turn(host, policy, label, duration, revoke):
            receipt = host.confirm(policy)
            assert receipt
            start = time.monotonic()
            lease = duration or 25000
            # This deadline already runs during cold restoration. Report
            # which phase consumed it without moving the grant or retrying.
            ready = None
            first = None
            try:
                assert host.launch(policy, receipt, lease=lease)
                server = host.running
                ready = round(1000 * (time.monotonic() - start), 2)
                assert ev.read(server.port, "ok") == b"first-version"
                first = round(1000 * (time.monotonic() - start), 2)
            finally:
                print("public launch", label, "lease_ms", lease, "ready_ms", ready,
                      "first_reply_ms", first, "elapsed_ms", round(1000 * (time.monotonic() - start), 2),
                      flush=True)
            client, peer = relay(ev, server, root)
            with client, peer:
                peer.sendall(CHUNKED + chunks(b"x"))
                with ev.response(client) as partial:
                    assert partial.read(1) == b"x"
                    if not duration:
                        start = time.monotonic()
                    revoke()
                    if duration:
                        assert host.guard.poll() is None and server.proc.poll() is None
                    joined(host, start, "public "+label, duration)
                    retired(peer)
                    incomplete(partial)
            host.drain()
            assert server.stats.finished == 1 and server.stats.stopped == 1

        def partition():
            assert services.policy.command(b"B") == b"Y"
            services.approve(next_policy)
            recover(b)
            assert not b.activate(next_policy)

        partial_turn(a, rotated, "partition", PARTITION_MS, partition)
        partial_turn(b, next_policy, "expiry", PARTITION_MS, lambda: None)
        assert not a.activate(next_policy)  # stale disk after losing the partition
        recover(a)

        def withdraw():
            assert services.policy.command(b"V") == b"Y"

        partial_turn(a, next_policy, "withdrawal", 0, withdraw)
        recover(b)
        assert not b.activate(next_policy)
        print("ok public partition, expiry, reconciled restart and withdrawal without replay")


def cases(ev, binary, writer, receiver, root, benchmark=None, mixed=None, *, native, detailed=False):
    certificates(root)
    keys = [issuer(root, name+".key") for name in ("first", "second")]
    current, rollback = [Policy(i, public, sign(key, (root/"ca.pem").read_bytes(), i))
                         for i, (key, public) in enumerate(keys, 10)]
    with ExitStack() as stack:
        trace = stack.enter_context(tempfile.TemporaryFile()) if detailed else None

        def launch(resources, exe, grant, key, floor, observed, guard=None):
            image = root / ("second-version" if floor == 10 else "first-version")
            durable(grant, "control.db", image.read_bytes())
            instance = Server(resources, exe, grant, key, floor, observed, image.read_bytes(), native=native, budget=3500)
            instance.supervisor = guard
            instance.trace = trace
            return instance

        fenced_servers(ev, binary, writer, root, launch, current, rollback)
        services = provision(stack, root, current)
        host = Supervisor(stack, root, writer, binary, services, controller=launch)
        durable(host.grant, "managed.bin", current.blob)
        for interrupt in (False, True):
            with ExitStack() as startup:
                candidate = launch(startup, binary, host.grant, current.signer, 10, int(time.time()))
                if not interrupt:
                    durable(host.grant, "control.db", (root/"first-version").read_bytes())
                candidate.advance(10, current.blob, interrupt=interrupt, reject=not interrupt)
        print("ok unapproved backup and interrupted startup before public readiness")
        for denial in ({"policy": "offline"}, {"clock": "offline"}, {"clock": "stale"}):
            assert not host.activate(current, **denial) and host.running is None
        print("ok cold authority and clock refusal before listener launch")
        assert host.activate(current)
        # The POST is already on the wire. Losing policy admission
        # must drain its generation, never redirect it to a fallback.
        client, peer = relay(ev, host.running, root)
        with client, peer:
            peer.sendall(CHUNKED + chunks(b"x"))
            with ev.response(client) as partial:
                assert partial.read(1) == b"x"
                assert not host.activate(current, policy="offline")
                assert host.running is None
                retired(peer)
                incomplete(partial)
        assert host.activate(current)
        server = host.running
        assert not select.select([server.sock], [], [], 0)[0]
        print("ok policy outage during staged POST, partial stream drained without replay")
        live.version(ev, server, root, b"second-version")
        live.complete(ev, server, root)
        live.cancellation(ev, server, root)
        live.invalid(ev, server, root)
        live.uploads(ev, server, root)
        # The restored guest parked its second chunk behind a timer.
        # Control loss must invalidate the socket even during suspension.
        with ev.request(server.port, "stream") as sock, ev.response(sock) as reply:
            assert reply.read(len(ev.FIRST)) == ev.FIRST
            host.drain()
            incomplete(reply)
        assert server.stats.revoked_streams == 1
        assert server.stats.finished == 27 and server.stats.coded_stopped == 3
        assert server.stats.short_posts == 2 and server.stats.cancelled_writes == 1
        assert server.stats.short_writes > 0 and server.stats.coded_frames > 32
        assert server.stats.cancelled >= 4 and server.stats.waits > 0
        assert host.activate(current)
        server = host.running
        streams(ev, server, root)
        stop_cases(ev, server, root)
        old, origin = saturation(ev, server, root, stack)
        slow = stack.enter_context(ev.request(server.port, "bulk", "gzip", ev.BLOCK, slow=True))
        parked = stack.enter_context(ev.response(slow))
        assert parked.read(1)
        time.sleep(.12)
        # Only the control owner is killed. DD must stop and join its own
        # workers without help from the next generation or any new client.
        drain_begin = time.monotonic()
        server.supervisor.kill()
        assert server.supervisor.wait(timeout=5) == -signal.SIGKILL
        assert server.proc.wait(timeout=12) == 0
        print("control loss to joined server ms", round((time.monotonic()-drain_begin)*1000, 2), flush=True)
        for peer, reply in old:
            retired(peer)
            incomplete(reply)
        assert live.remaining(origin) < len(ev.BLOCK)*8
        services.approve(rollback)
        assert not host.activate(rollback, policy="uncertain")
        assert host.running is None
        assert server.stats.full == 16 and server.stats.stopped >= 16
        assert server.stats.parts >= 13 and server.stats.blocked > 0
        assert server.stats.started >= 2 and server.stats.timers and server.stats.emitted
        assert server.stats.waits and server.stats.cancelled >= 2
        assert server.stats.revoked_streams == 2
        assert server.stats.coded_stopped == 7 and server.stats.coded_frames > 0
        incomplete(parked)
        assert not host.activate(current)
        assert not host.activate(rollback)
        assert services.reconcile()[:113] == rollback.record(1)[:113]
        assert host.activate(rollback)
        server = host.running
        assert ev.read(server.port, "ok") == b"first-version"
        assert not select.select([server.sock], [], [], 0)[0]
        sock, peer = relay(ev, server, root)
        with sock, peer:
            peer.sendall(FIXED)
            with ev.response(sock) as reply:
                assert reply.read() == b"x\0y"
        # A new explicit coded POST must produce the newly deployed value.
        live.version(ev, server, root, b"first-version")
        records = capture(ev, server.port)
        if benchmark:
            benchmark(server)
        host.drain()
        assert server.stats.finished == 2
        receive(receiver, root, records)
        print("ok supervisor SIGKILL with 16 transfers, confirmed restart and route rollback without replay")
        if mixed:
            with tempfile.TemporaryFile() as trace:
                @contextmanager
                def producer():
                    assert host.activate(rollback)
                    try:
                        yield host.running.port
                    finally:
                        host.drain()

                mixed(producer, trace)


def main():
    if not __debug__:
        raise SystemExit("Tests require assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    parser.add_argument("--native-guest", action="store_true")
    parser.add_argument("--trace-mixed", action="store_true")
    parser.add_argument("--stock", type=Path)
    parser.add_argument("--native-stock", type=Path, help="native stock DD executable for timed public requests")
    parser.add_argument("--rounds", type=int, default=0, help="paired public workload rounds per arm")
    parser.add_argument("--mixed-rounds", type=int, default=0, help="matched live bulk rounds per coding")
    args = parser.parse_args()
    if not 0 <= args.mixed_rounds <= 50:
        parser.error("--mixed-rounds requires 0 to 50 rounds")
    if args.rounds and (not args.stock or not 1 <= args.rounds <= 100):
        parser.error("--rounds requires --stock and 1 to 100 rounds")
    if bool(args.native_stock) != bool(args.native_guest and args.rounds):
        parser.error("--native-stock is required exactly when combining --native-guest and --rounds")
    if args.trace_mixed and not (args.native_guest and args.mixed_rounds and not args.rounds):
        parser.error("--trace-mixed requires --native-guest --mixed-rounds N without --rounds")
    build_reference()
    receiver = build(args.profile)
    writer = build(args.profile, "admission")
    if args.mixed_rounds:
        arm = build(args.profile, "bench_worker", costs=args.trace_mixed)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        mixed = None
        if args.mixed_rounds:
            import mixed_bench

            def mixed(producer, trace):
                mixed_bench.compare(ev, producer, work, arm, trace, args.mixed_rounds, native=args.native_guest,
                                    detailed=args.trace_mixed)

        def stage(entry):
            outbound(entry.parent)
            integrate(entry)
            if mixed:
                mixed_bench.instrument(entry, native=args.native_guest)
                if args.trace_mixed:
                    import phases
                    phases.instrument(entry)

        if args.native_guest:
            from native_guest import compile_host
            ev, entry, binary = compile_host(work, args.profile, stage, trace=args.trace_mixed)
        else:
            ev, entry, _ = shared(work)
            stage(entry)
            binary = compile_server(args.profile, entry)
        command = ["/usr/bin/python3", "-B", Path(__file__).with_name("images.py"), entry.parent, work]
        if args.stock:
            command.append(args.stock)
        subprocess.run(command, check=True, timeout=120)
        benchmark = None
        if args.rounds:
            from route_bench import compare

            def benchmark(server):
                compare(ev, server, args.native_stock or args.stock, entry.parent, args.rounds,
                        native=args.native_guest)
        cases(ev, binary, writer, receiver, work, benchmark, mixed, native=args.native_guest, detailed=args.trace_mixed)


if __name__ == "__main__":
    main()
