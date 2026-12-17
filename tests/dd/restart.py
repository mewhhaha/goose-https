"""D10. External supervisor fixture and process-crash tests, Linux x64."""
import argparse
import base64
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import tempfile
import time

from authority_peer import Provision
from compare import expected_worker, worker
from managed import Controller, MISSING, RULE, connect, context, issuer, post, retired, sign
from native import build
from reference import FIXED, PARTIAL, build_reference, certificates, oracle

PHASES = b"CPWFRD"


@dataclass(frozen=True)
class Policy:
    epoch: int
    signer: str
    blob: bytes

    def record(self, observed):
        return struct.pack("<8sq32s65sq", b"DDSTv01\n", self.epoch, hashlib.sha256(self.blob).digest(),
                           base64.b64decode(self.signer, validate=True), observed)


def durable(directory, name, data):
    # External bootstrap and publisher. Never used to commit candidate state.
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, directory / name)
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def exclusive(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def transact(writer, state, lock, anchor, target, blob, *, cut=None, accept=True, sync_error=None):
    assert len(anchor) == len(target) == 121
    request = anchor + target + struct.pack("<3q", 7, len(RULE), len(blob)) + RULE + blob
    cmd = [writer, "--allow-files", state, "--", state]
    if sync_error is not None:
        assert sync_error in (1, 2) and cut is None and accept is False
        trace = state.parent / "fsync.log"
        cmd = ["strace", "-o", trace, "-yy", "-e", "trace=fsync,renameat",
               f"--inject=fsync:error=EIO:when={sync_error}", *cmd]
    # Keep the lock through the child even if the supervisor terminates.
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          pass_fds=(lock,)) as proc:
        try:
            if cut is None:
                out, err = proc.communicate(request, timeout=8)
                assert proc.returncode == 0 and not err and out in (b"Y", b"N"), (out, err)
                if sync_error is not None:
                    calls = trace.read_text().splitlines()
                    syncs = [line for line in calls if line.startswith("fsync(")]
                    assert len(syncs) == sync_error and str(state / "pending") in syncs[0], calls
                    assert "EIO" in syncs[-1] and "(INJECTED)" in syncs[-1], calls
                    assert sum(line.startswith("renameat(") for line in calls) == sync_error-1, calls
                    if sync_error == 2:
                        assert f"<{state}>" in syncs[-1] and "= 0" in syncs[0], calls
                success = out == b"Y"
                if accept is not None:
                    assert success == accept
                return success
            assert cut in PHASES
            proc.stdin.write(request)
            proc.stdin.flush()
            for phase in PHASES:
                assert select.select([proc.stdout], [], [], 8)[0]
                got = proc.stdout.read(1)
                assert got == bytes([phase]), (phase, got)
                if phase == cut:
                    proc.kill()
                    assert proc.wait(timeout=5) == -signal.SIGKILL
                    assert not proc.stdout.read() and not proc.stderr.read()
                    return
                proc.stdin.write(b"+")
                proc.stdin.flush()
        finally:
            if proc.poll() is None:
                proc.kill()


def crash_cases(writer, cuts, root, first, second):
    for phase in PHASES:
        state = root / ("cut-" + chr(phase))
        state.mkdir(mode=0o700)
        now = int(time.time())
        old = first.record(now-1)
        new = second.record(now)
        durable(state, "current", old)
        with exclusive(state) as lock:
            transact(cuts, state, lock, old, new, second.blob, cut=phase)
        renamed = phase in b"RD"
        current = new if renamed else old
        assert (state / "current").read_bytes() == current
        if not renamed:
            assert (state / "pending").read_bytes() == new[:dict(C=0, P=48, W=121, F=121)[chr(phase)]]
        else:
            assert not (state / "pending").exists()
        with exclusive(state) as lock:
            # A pending file is never authority. Before external confirmation
            # a new disk record disagrees with the independent old head.
            transact(writer, state, lock, new if not renamed else old, new, second.blob, accept=False)
            assert (state / "current").read_bytes() == current
            # Model an authenticated resolution of the interrupted transaction.
            # Never derive the authoritative head by asking the directory.
            policy = second if renamed else first
            transact(writer, state, lock, current, current, policy.blob)
            assert not (state / "pending").exists()
            transact(writer, state, lock, current, new, second.blob)
            assert (state / "current").read_bytes() == new
            transact(writer, state, lock, new, old, first.blob, accept=False)
        print("ok interrupted writer", chr(phase), "new" if renamed else "old", "restart and reconcile")


def sync_cases(writer, root, first, second):
    for step in (1, 2):
        state = root / f"sync-{step}"
        state.mkdir(mode=0o700)
        now = int(time.time())
        old, new = first.record(now-1), second.record(now)
        durable(state, "current", old)
        with exclusive(state) as lock:
            transact(writer, state, lock, old, new, second.blob, sync_error=step, accept=False)
            assert (state / "current").read_bytes() == (old if step == 1 else new)
            if step == 2:
                # The rename is visible but the directory was not synced.
                # No local observation can resolve the uncertain commit.
                transact(writer, state, lock, old, new, second.blob, accept=False)
            approved = old if step == 1 else new
            transact(writer, state, lock, approved, new, second.blob)
            assert (state / "current").read_bytes() == new
        print("ok injected fsync EIO", "file" if step == 1 else "directory", "no acknowledgement")


def reject_cases(writer, root, first, second, key, replacement):
    state = root / "negative"
    state.mkdir(mode=0o700)
    now = int(time.time())
    anchor = first.record(now-5)
    next_head = second.record(now)
    pem = (root / "ca.pem").read_bytes()
    with exclusive(state) as lock:
        def reject(target, artifact):
            transact(writer, state, lock, anchor, target, artifact, accept=False)

        reject(next_head, second.blob)
        assert not (state / "current").exists()
        for invalid in (b"", anchor[:48], anchor+b"x", bytes(121), next_head):
            durable(state, "current", invalid)
            reject(next_head, second.blob)
            assert (state / "current").read_bytes() == invalid
        durable(state, "current", anchor)
        (state / "pending").mkdir()
        reject(next_head, second.blob)
        (state / "pending").rmdir()
        for sample in (0, -1, now-6, now+600):
            reject(second.record(sample), second.blob)
        # Positive but stale trusted samples must fail even with an older disk floor.
        prior = first.record(now-120)
        durable(state, "current", prior)
        transact(writer, state, lock, prior, second.record(now-60), second.blob, accept=False)
        durable(state, "current", anchor)
        for bad in (Policy(9, first.signer, sign(key, pem, 9)),
                    Policy(10, first.signer, sign(key, pem, 10)),
                    Policy(10, replacement.signer, first.blob),
                    Policy(11, replacement.signer, second.blob),
                    Policy(11, first.signer, sign(key, pem, 11, end=now-1)),
                    Policy(11, first.signer, sign(key, pem+b"junk", 11)),
                    Policy(11, first.signer, sign(key, pem, 11, [(8, RULE)])),
                    Policy(11, first.signer, second.blob[:-1]+b"!")):
            reject(bad.record(now), bad.blob)
        reject(next_head, first.blob)
        assert (state / "current").read_bytes() == anchor and not (state / "pending").exists()
        # Same disk and old signed bundle are self-consistent. Only the
        # independently retained commitment detects this complete rollback.
        transact(writer, state, lock, anchor, next_head, second.blob)
        durable(state, "current", anchor)
        transact(writer, state, lock, next_head, first.record(now), first.blob, accept=False)
        transact(writer, state, lock, next_head, next_head, second.blob, accept=False)
        assert (state / "current").read_bytes() == anchor
        # Negative control. Intentionally replace the external anchor too.
        # This disposable authority has no transport or worker grant.
        transact(writer, state, lock, anchor, first.record(now), first.blob)
        print("ok clock, signature, state, rules, epoch and key rejection")
        print("ok external commitment rejects restored disk, rollback of both is undetectable")


def provision(stack, root, initial, sync_error=None):
    """External bootstrap is an explicit, one-time action. Restart never calls it."""
    state, grant = root/"authority", root/"public"
    state.mkdir(mode=0o700)
    grant.mkdir(mode=0o700)
    record = initial.record(int(time.time())-1)
    services = Provision(stack, record, sync_error)
    durable(state, "current", record)
    return services


class Supervisor:
    """Test launcher. No approval key, time source or head of its own."""
    def __init__(self, stack, root, writer, managed, services, controller=Controller):
        self.controller = controller
        self.state = root/"authority"
        self.grant = root/"public"
        self.lock = stack.enter_context(exclusive(self.state))
        self.writer, self.managed, self.services = writer, managed, services
        self.running = self.owner = self.guard = None
        self.stack = ExitStack()
        stack.callback(self.stack.close)

    def retire(self):
        assert self.running is not None
        self.guard.stdin.close()
        self.guard.wait(timeout=4)
        self.running.stop()
        self.stack.close()
        proof = self.owner
        self.running = self.owner = self.guard = None
        return proof

    def drain(self):
        if self.running is not None:
            # A deadline, a dead guardian or loss of the policy channel
            # alone can never authorize a competing generation.
            proof = self.retire()
            assert self.services.policy.command(b"D"+proof) == b"Y"

    def activate(self, assignment, *, lease=25000, **options):
        receipt = self.confirm(assignment, **options)
        return bool(receipt) and self.launch(assignment, receipt, lease=lease)

    def confirm(self, assignment, *, policy="", clock="", candidate=None, scope=None):
        self.drain()
        blob = assignment.blob if candidate is None else candidate
        durable(self.grant, "managed.bin", blob)
        with ExitStack() as channels:
            authority = self.services.policy.open(channels, policy)
            source = self.services.clock.open(channels, clock)
            request = (self.services.scope if scope is None else scope) + assignment.record(0)[:113]
            request += struct.pack("<5q", authority, source, 7, len(RULE), len(blob)) + RULE + blob
            answer = subprocess.run([self.writer, "--allow-files", self.state, "--", self.state],
                                    input=request, pass_fds=(self.lock, authority, source),
                                    capture_output=True, timeout=8, check=True)
            assert not answer.stderr
            if answer.stdout == b"N":
                return False
            assert len(answer.stdout) == 153
            observed, = struct.unpack("<q", answer.stdout[113:121])
            assert answer.stdout[:121] == assignment.record(observed)
            return answer.stdout

    def launch(self, assignment, receipt, *, lease=25000, fault=""):
        assert self.running is None and len(receipt) == 153
        observed, = struct.unpack("<q", receipt[113:121])
        if receipt[:121] != assignment.record(observed):
            return False
        with ExitStack() as channels:
            fd = self.services.policy.open(channels, fault, lease=lease)
            guard = self.stack.enter_context(subprocess.Popen(
                [self.writer, "--"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=(fd,)))
            self.stack.callback(lambda: guard.kill() if guard.poll() is None else None)
            guard.stdin.write(struct.pack("<q", fd)+self.services.scope+receipt)
            guard.stdin.flush()
            assert select.select([guard.stdout], [], [], 4)[0], "watchdog startup"
            serial = guard.stdout.read(8)
            if not serial:
                assert guard.wait(timeout=3) == 0
                self.stack.close()
                return False
            assert len(serial) == 8 and struct.unpack("<q",serial)[0] > 0
        self.owner = receipt[121:] + serial
        self.guard = guard
        ctrl = self.controller(self.stack, self.managed, self.grant, assignment.signer,
                               floor=assignment.epoch, observed=observed, guard=guard)
        ctrl.advance(assignment.epoch, assignment.blob)
        self.running = ctrl
        return True


def live_cases(admission, managed, stock, root, first, second, replacement, old_key):
    expected = expected_worker(oracle(root, FIXED))
    # The only stock selection is a separate, trusted choice made before
    # managed admission. No reference process is available to the DD pool.
    assert worker(stock, root, FIXED, mode="curl") == expected
    assert worker(stock, root, None, mode="curl", rules="") == {
        "error": "destination not allowed by egress_allow_hosts"}
    assert worker(stock, root, None, mode="curl", unavailable=True) == {
        "error": "legacy transport unavailable"}
    print("ok preselected stock once, denied route zero, unavailable stock terminal")

    with ExitStack() as stack:
        services = provision(stack, root, first)
        host = Supervisor(stack, root, admission, managed, services)
        try:
            with exclusive(host.state):
                raise AssertionError("a second publisher obtained the lock")
        except BlockingIOError:
            pass
        assert host.activate(first)
        ctrl = host.running
        for value in (0, -1, int(time.time())-60, int(time.time())+600):
            ctrl.submit(sample=value, accept=False)
        ctrl.quiet()
        # Two uncollected completions and two active POSTs, on all four
        # workers. Stop admission before replacing any published bytes.
        for realm in (7, 8, 7, 9):
            ctrl.submit(realm)
        old = [connect(ctrl.sock, context(root)) for _ in range(4)]
        for i, peer in enumerate(old):
            post(peer)
            peer.sendall(FIXED if i < 2 else PARTIAL)
        ctrl.wait(2)
        ctrl.advance(second.epoch, second.blob, accept=False)
        ctrl.descriptors(23)  # includes the read-only liveness pipe
        assert (host.state / "current").read_bytes() == services.head()
        services.approve(second)
        assert host.activate(second)
        for peer in old:
            retired(peer)
        assert (host.state / "current").read_bytes() == services.head()
        print("ok multi-realm barrier joins four DD workers before epoch advance")

        def request():
            current = host.running
            seq = current.submit(8)
            peer = connect(current.sock, context(root))
            post(peer)
            peer.sendall(FIXED)
            current.finish(expected, seq)
            current.quiet()
            return peer

        idle = request()
        assert host.activate(second)  # restart, same key and signed bytes
        retired(idle)
        idle = request()
        assert not host.activate(replacement, clock="zero")
        assert host.running is None
        retired(idle)
        # Neither a stale publication nor an unauthorized signer may
        # cause selection of the stock trust set.
        assert not host.activate(first)
        services.approve(replacement)
        assert not host.activate(replacement, candidate=second.blob)
        assert host.running is None
        assert not host.activate(replacement, policy="uncertain")
        assert host.running is None
        assert not host.activate(second)  # local rename won, anchor still old
        assert host.running is None
        # An independent decision resolves the uncertain new head. Use
        # the original proposed bytes retained by the authority, never disk.
        pending = services.reconcile()
        assert pending[:113] == replacement.record(1)[:113]
        assert host.activate(replacement)
        host.running.finish(MISSING, host.running.submit(9))  # realm removed at rotation
        host.running.quiet()
        peer = request()
        stale = Policy(13, replacement.signer, sign(old_key, (root / "ca.pem").read_bytes(), 13))
        assert not host.activate(stale)
        retired(peer)
        assert host.running is None
        assert host.activate(replacement)
        print("ok same-head restart, missing time, uncertain commit, key rotation and revoked signer")

        ctrl = host.running
        durable(host.grant, "managed.bin", second.blob)
        ctrl.finish(MISSING, ctrl.submit())
        ctrl.quiet()
        durable(host.grant, "managed.bin", replacement.blob)
        seq = ctrl.submit()
        with connect(ctrl.sock, context(root)) as peer:
            post(peer)
            peer.sendall(PARTIAL)
        ctrl.finish({"error": "incomplete response"}, seq)
        ctrl.quiet()
        # Revoke reliable time while a POST is outstanding. Even a new
        # launcher must wait for explicit work after recovery.
        ctrl.submit()
        peer = connect(ctrl.sock, context(root))
        post(peer)
        peer.sendall(PARTIAL)
        assert not host.activate(replacement, clock="zero")
        retired(peer)
        assert host.running is None
        assert host.activate(replacement)
        host.running.quiet()
        host.drain()
        print("ok altered worker grant, partial POST and clock loss during flight, no replay")


def authority_cases(binary, managed, directory, first, second, rotated):
    # The authority and time service live outside every launcher's lifetime.
    # Keys and the admin channel never enter the Goose or DD process.
    root = directory/"cold"
    root.mkdir()
    with ExitStack() as external:
        services = provision(external, root, first)
        initial = services.head()
        disk = root/"authority"/"current"

        def boot(assignment, accept=False, **faults):
            with ExitStack() as launch:
                owner = Supervisor(launch, root, binary, managed, services)
                assert owner.activate(assignment, **faults) == accept, faults
                if accept:
                    assert disk.read_bytes() == services.head()
                    owner.running.quiet()
                    owner.drain()
                assert owner.running is None

        for domain in ("policy", "clock"):
            for fault in ("offline", "stall", "short", "oversize", "scope"):
                boot(first, **{domain: fault})
                assert disk.read_bytes() == services.head() == initial
        for fault in ("zero", "stale", "future", "rollback"):
            boot(first, clock=fault)
        boot(first, scope=os.urandom(32))
        boot(first, policy="bad-P")
        boot(second)  # even a correctly signed future epoch requires approval
        assert disk.read_bytes() == services.head() == initial
        disk.unlink()
        boot(first)
        assert not disk.exists()
        durable(disk.parent, "current", initial)
        boot(first, True)
        print("ok independent cold provision, missing disk, offline, stalled, malformed, scope and clock rejection")

        boot(first, clock="replay-T")
        boot(first, policy="replay-P")
        # An actual commit may have happened before the acknowledgement
        # was corrupted, lost or replayed. Only a new handshake can admit.
        for fault in ("replay-C", "bad-C"):
            boot(first, policy=fault)
            assert disk.read_bytes() == services.head()
            boot(first, True)
        services.approve(second)
        boot(second, policy="lost")
        assert disk.read_bytes() == services.head() and services.head()[:113] == second.record(0)[:113]
        boot(first)
        boot(second, True)
        good = services.head()
        durable(disk.parent, "current", initial)
        boot(first)
        boot(second)
        assert disk.read_bytes() == initial and services.head() == good
        # Recovery data is supplied by the independent authority, never
        # selected by whichever bytes appear in the local directory.
        durable(disk.parent, "current", good)
        boot(second, True)
        boot(rotated)
        services.approve(rotated)
        boot(rotated, policy="uncertain")
        boot(second)
        boot(rotated)
        assert services.reconcile() == disk.read_bytes()
        boot(rotated, True)
        boot(second)
        boot(Policy(rotated.epoch, first.signer, rotated.blob))
        assert services.head() == disk.read_bytes()
        print("ok independent replay protection for T/P/C, lost ACK, restart, disk rollback, pending CAS and signer rotation")


def run(profile):
    build_reference()
    stock = build(profile)
    managed = build(profile, "dd_managed")
    writer = build(profile, "state")
    cuts = build(profile, "state", cuts=True)
    admission = build(profile, "admission")
    import assignments
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        assignments.cases(admission,Path(tmp),stack)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        certificates(root)
        pem = (root / "ca.pem").read_bytes()
        key, signer = issuer(root, "first.key")
        other, successor = issuer(root, "rotated.key")
        first = Policy(10, signer, sign(key, pem, 10))
        second = Policy(11, signer, sign(key, pem, 11))
        replacement = Policy(12, successor, sign(other, pem, 12, table=[(7, RULE), (8, RULE)]))
        crash_cases(writer, cuts, root, first, second)
        sync_cases(writer, root, first, second)
        reject_cases(writer, root, first, second, key, replacement)
        authority_cases(admission, managed, root, first, second, replacement)
        live_cases(admission, managed, stock, root, first, second, replacement, key)
        import fencing
        fencing.cases(admission, managed, root, first, second, replacement)
        import broker_recovery
        broker_recovery.cases(admission, managed, root, first, second, replacement)
        fencing.ordered_resume(admission, managed, root, first, replacement)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    run(parser.parse_args().profile)
