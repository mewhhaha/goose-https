"""D25. Independent policy process cuts against the actual AOT admission and DD."""
from contextlib import ExitStack
import os
import signal
import socket
import subprocess
import sys
import time

import authority_peer
from broker_store import CUTS, read_state
from fencing import joined, number, quiet, recover, replica, saturate
from restart import Supervisor, provision


def disk(services):
    directory = os.open(services.directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return read_state(directory, services.scope)
    finally:
        os.close(directory)


def rejects_start(services, bootstrap=b"", scope=None):
    # No inherited lock fd, no response on failed startup, no auto-bootstrap.
    admin, child = socket.socketpair(*authority_peer.PAIR)
    with admin, child:
        admin.settimeout(4)
        with subprocess.Popen([sys.executable, "-B", authority_peer.__file__, "policy",
                               services.directory], stdin=child) as process:
            child.close()
            admin.sendall((scope or services.scope)+bootstrap)
            assert admin.recv(1) == b""
            assert process.wait(timeout=4) == 78


def unavailable(services, command):
    admin = services.policy.admin
    admin.sendall(command)
    assert admin.recv(512) == b"", "operation acknowledged despite interruption"


def check_sync(services, count):
    path = services.directory
    lines = (path.parent / (path.name+".trace")).read_text().splitlines()
    syncs = [line for line in lines if line.startswith("fsync(")]
    assert len(syncs) == count and "(INJECTED)" in syncs[-1] and "EIO" in syncs[-1], lines
    sequence = [line.split("(", 1)[0] for line in lines if line.startswith(("fsync(", "renameat("))]
    assert sequence == ["fsync", "renameat", "fsync"]*(count//2) + ["fsync"]*(count%2), lines
    for i, line in enumerate(syncs):
        assert f"<{path if i % 2 else path/'next'}>" in line, line
        if i+1 != count:
            assert "= 0" in line


def interrupted(writer, binary, root, first, successor, op, cut):
    # Two syncs each for initialization, C and (except for F cuts) F.
    base = 4 if op == b"F" else 6
    sync = {"file-error": base+1, "dir-error": base+2}.get(cut)
    visible = cut in ("rename", "dir-error", "directory")
    with ExitStack() as stack:
        home = root/("broker-"+op.decode()+"-"+cut)
        home.mkdir()
        services = provision(stack, home, first, sync)
        old = Supervisor(stack, home, writer, binary, services)
        new = replica(stack, home/"replica", writer, binary, services)
        receipt = old.confirm(first)
        assert receipt
        if not sync:
            assert services.policy.command(b"K"+op+cut.encode()) == b"Y"
        if op == b"F":
            assert not old.launch(first, receipt) and old.running is None
        else:
            assert old.launch(first, receipt)
            proof = old.owner
            assert proof == disk(services).owner
            if op == b"V":
                peers = saturate(old.running, root)
                start = time.monotonic()
                unavailable(services, b"V")
                joined(old, start, "broker withdrawal "+cut)
                quiet(old, peers)
                assert old.retire() == proof
            else:
                assert old.retire() == proof
                unavailable(services, b"D"+proof)

        services.restart(stack, 74 if sync else -signal.SIGKILL)
        if sync:
            check_sync(services, sync)
        state = disk(services)
        assert state.current == receipt[:121] == services.head()
        assert state.highest == first.epoch
        assert (state.approved is None) == (op == b"V" and visible)
        expected_owner = visible if op == b"F" else (op == b"V" or not visible)
        assert bool(state.owner) == expected_owner
        assert state.serial == int(op != b"F" or visible)
        if expected_owner:
            assert state.owner[:32] == receipt[121:] and number(state.owner) == state.serial
        # The *old* approval never authorizes a fresh grant on reboot.
        assert not old.launch(first, receipt)
        assert not old.activate(first)
        assert services.policy.command(b"A"+first.record(0)[:113]) == b"N"
        services.approve(successor)
        recover(new)
        if expected_owner:
            assert not new.activate(successor)
            assert services.policy.command(b"D"+bytes(40)) == b"N"
            if op == b"F":
                # No acknowledged claim and no join proof. Refuse takeover
                # even after another crash. Never fabricate a release.
                services.policy.proc.kill()
                services.restart(stack, -signal.SIGKILL)
                assert disk(services).owner == state.owner
                assert disk(services).highest == successor.epoch
                assert not new.activate(successor)
                print("ok durable orphan blocks takeover", cut)
                return
            assert services.policy.command(b"D"+proof) == b"Y"
        assert new.activate(successor)
        assert number(new.owner) > state.serial
        if op != b"F":
            assert services.policy.command(b"D"+proof) == b"N"
        assert disk(services).owner == new.owner
        new.drain()
        assert disk(services).owner is None
        print("ok durable", op.decode(), cut, "visible", visible, "joined successor")


def members(writer, binary, root, first, second, rotated):
    with ExitStack() as stack:
        home = root/"broker-members"
        home.mkdir()
        services = provision(stack, home, first)
        old = Supervisor(stack, home, writer, binary, services)
        initial = services.head()
        rejects_start(services)
        held = old.confirm(first)
        assert held
        services.approve(second)
        assert not old.activate(second, policy="uncertain")
        pending = disk(services).pending
        assert pending and pending == (old.state/"current").read_bytes()
        services.policy.proc.kill()
        assert services.policy.proc.wait(timeout=3) == -signal.SIGKILL
        rejects_start(services, bootstrap=initial)
        rejects_start(services, scope=os.urandom(32))
        path = services.directory/"head"
        original = path.read_bytes()
        path.unlink()
        rejects_start(services)
        for corrupt in (original[:-1], original+bytes(1), bytes([original[0]^1])+original[1:]):
            path.write_bytes(corrupt)
            rejects_start(services)
        path.write_bytes(original)
        services.restart(stack, -signal.SIGKILL)
        assert not old.launch(first, held)
        assert services.policy.command(b"A"+rotated.record(0)[:113]) == b"N"
        assert services.reconcile() == pending
        assert not old.activate(second)
        services.approve(rotated)
        assert old.activate(rotated)
        old.drain()
        print("ok member lock, missing/damaged/cross-scope state, pending CAS and withdrawn tickets")


def cases(writer, binary, root, first, second, rotated):
    for op in (b"F", b"V", b"D"):
        for cut in (*CUTS, "file-error", "dir-error"):
            interrupted(writer, binary, root, first, rotated, op, cut)
    members(writer, binary, root, first, second, rotated)
    print("ok 18 interrupted broker transitions including six injected fsync errors")
