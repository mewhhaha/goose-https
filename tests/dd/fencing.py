"""Deterministic D22 races. Each launch uses fresh AOT processes and a private lock."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
from threading import Barrier
import struct
import time

from managed import connect, context, post, retired
from reference import FIXED, PARTIAL
from restart import Supervisor, durable, provision

JOIN_SECONDS = 2.0
PARTITION_MS = 3000


def replica(stack, root, writer, binary, services, **kw):
    root.mkdir()
    (root/"authority").mkdir(mode=0o700)
    (root/"public").mkdir(mode=0o700)
    durable(root/"authority", "current", services.head())
    return Supervisor(stack, root, writer, binary, services, **kw)


def recover(host):
    # Explicit repair from the external record, never from a local proposal.
    assert host.running is None
    durable(host.state, "current", host.services.head())


def race(a, b, assignment):
    stale = a.confirm(assignment)
    recover(b)
    latest = b.confirm(assignment)
    assert stale[:113] == latest[:113] and stale[121:] != latest[121:]
    # Neither claimant is active yet. Even if the older claimant arrives
    # first, its confirmation cannot authorize a launch.
    gate = Barrier(2, timeout=5)

    def claim(host, receipt):
        gate.wait()
        return host.launch(assignment, receipt)

    with ThreadPoolExecutor(max_workers=2) as pool:
        left = pool.submit(claim, a, stale)
        right = pool.submit(claim, b, latest)
        assert not left.result() and right.result()
    assert a.running is None and b.running is not None
    assert not a.activate(assignment)
    return latest


def saturate(ctrl, root):
    for _ in range(4):
        ctrl.submit()
    peers = [connect(ctrl.sock, context(root)) for _ in range(4)]
    for peer in peers:
        post(peer)
    for peer in peers[:3]:
        peer.sendall(FIXED)
    peers[3].sendall(PARTIAL)
    ctrl.wait(3)
    for _ in range(12):
        ctrl.submit()
    ctrl.submit(accept=False)
    ctrl.descriptors(23)
    assert len(ctrl.pending) == 16
    return peers


def joined(host, start, label, lease_ms=0):
    ctrl = host.running
    deadline = start + lease_ms/1000 + JOIN_SECONDS
    assert host.guard.wait(timeout=max(0, deadline-time.monotonic())) == 0
    assert ctrl.proc.wait(timeout=max(0, deadline-time.monotonic())) == 0
    workers = (ctrl.workers if hasattr(ctrl, "workers")
               else [Path("/proc", pid) for pid in ctrl.pids])
    assert workers and not any(p.exists() for p in workers)
    now = time.monotonic()
    assert start + lease_ms/1000 <= now <= deadline
    print("ok fenced", label, "through worker join ms", round((now-start)*1000, 2),
          "budget", lease_ms+int(JOIN_SECONDS*1000), flush=True)


def quiet(host, peers):
    for peer in peers:
        retired(peer)
    host.running.quiet()
    # No completion may reach a consumer on this retired channel.
    assert not host.running.pipe.recv(1)


def suspended_revoke(host):
    # The partial POST worker can otherwise wake between the controller's
    # first and last slot cancels. Stop only the controller process so the
    # workers have to see watch loss independently of every slot eventfd.
    ctrl = host.running
    pid = ctrl.proc.pid
    os.kill(pid, signal.SIGSTOP)
    try:
        assert os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1])
        start = time.monotonic()
        assert host.services.policy.command(b"V") == b"Y"
        assert host.guard.wait(timeout=JOIN_SECONDS) == 0
        while ctrl.credits < 16:
            remaining = max(0, start + JOIN_SECONDS - time.monotonic())
            ready, _, _ = select.select([ctrl.sock, ctrl.events[0]], [], [], remaining)
            assert ctrl.sock not in ready, "queued connection after withdrawal"
            assert ctrl.events[0] in ready, "worker waited for suspended controller"
            ctrl.credits += os.eventfd_read(ctrl.events[0])
        assert ctrl.credits == 16
        assert not select.select(ctrl.events[1:], [], [], 0)[0]
        assert not select.select([ctrl.pipe], [], [], 0)[0]
        ctrl.quiet()
    finally:
        os.kill(pid, signal.SIGCONT)
    joined(host, start, "explicit revocation")
    print("ok suspended controller, 16 completions before slot cancels, no queued connection")


def cases(binary, managed, directory, first, second, rotated):
    with ExitStack() as stack:
        one = directory/"one"
        one.mkdir()
        services = provision(stack, one, first)
        a = Supervisor(stack, one, binary, managed, services)
        b = replica(stack, directory/"two", binary, managed, services)
        held = a.confirm(first)
        assert held
        recover(b)
        assert not b.activate(first, policy="uncertain")
        assert not a.launch(first, held)
        assert services.reconcile() == (b.state/"current").read_bytes()
        assert not a.launch(first, held)
        recover(a)
        print("ok same-epoch preparation invalidates prior ticket across uncertain commit and recovery")
        latest = race(a, b, first)
        peers = saturate(b.running, directory)
        previous = b.owner
        start = time.monotonic()
        services.approve(second)
        joined(b, start, "rotation")
        quiet(b, peers)
        # Kernel EOF and even observed worker exit do not release ownership.
        recover(a)
        assert not a.activate(second)
        assert services.policy.command(b"D"+bytes(40)) == b"N"
        b.drain()
        assert not b.launch(first, latest)
        print("ok two claimants, stale confirmation, joined handoff and spent ticket")

        receipt = a.confirm(second)
        start = time.monotonic()
        assert a.launch(second, receipt, lease=PARTITION_MS)
        assert number(a.owner) > number(previous)
        assert services.policy.command(b"D"+previous) == b"N"
        peers = saturate(a.running, directory)
        assert services.policy.command(b"B") == b"Y"  # silently drop revocation
        services.approve(rotated)
        assert not b.activate(rotated)
        assert a.guard.poll() is None and a.running.proc.poll() is None
        joined(a, start, "partition", PARTITION_MS)
        quiet(a, peers)
        assert not b.activate(rotated)
        a.drain()
        assert not b.activate(rotated)  # stale replica, despite external approval
        recover(b)

        receipt = b.confirm(rotated)
        start = time.monotonic()
        assert b.launch(rotated, receipt, lease=PARTITION_MS)
        peers = saturate(b.running, directory)
        joined(b, start, "expiry", PARTITION_MS)
        quiet(b, peers)
        b.drain()
        assert not b.launch(rotated, receipt)

        # A fresh launcher cannot use its restored disk until explicitly
        # reconciled. A higher fence is required even at the same epoch.
        recover(a)
        assert a.activate(rotated)
        peers = saturate(a.running, directory)
        suspended_revoke(a)
        quiet(a, peers)
        a.drain()
        assert not b.activate(rotated)
        assert services.policy.command(b"A"+rotated.record(0)[:113]) == b"N"
        print("ok four saturated shutdowns, no queued dispatch, no delivery, no automatic fallback")

    # A bad fence response cannot prove a grant was never allocated.
    # Isolate each uncertain case and require denial of the next launch.
    for i, (fault, duration) in enumerate([("mismatch", 5000), ("replay", 5000),
                                          ("", 0), ("", 25001)]):
        with ExitStack() as stack:
            isolated = directory/f"fault-{i}"
            isolated.mkdir()
            services = provision(stack, isolated, first)
            host = Supervisor(stack, isolated, binary, managed, services)
            assert host.activate(first)
            host.drain()
            ticket = host.confirm(first)
            assert not host.launch(first, ticket, fault=fault, lease=duration)
            assert not host.activate(first) and host.running is None
    print("ok malformed, replayed, zero and excessive lease responses deny takeover")


def number(owner):
    return struct.unpack_from("<q", owner, 32)[0]
