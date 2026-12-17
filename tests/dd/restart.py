"""D10. External supervisor fixture and process-crash tests, Linux x64."""
import argparse
import base64
from contextlib import contextmanager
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

from managed import RULE, issuer, sign
from native import build
from reference import certificates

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


def transact(writer, state, lock, anchor, target, blob, *, cut=None, accept=True):
    assert len(anchor) == len(target) == 121
    request = anchor + target + struct.pack("<3q", 7, len(RULE), len(blob)) + RULE + blob
    cmd = [writer, "--allow-files", state, "--", state]
    # Keep the lock through the child even if the supervisor terminates.
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          pass_fds=(lock,)) as proc:
        try:
            if cut is None:
                out, err = proc.communicate(request, timeout=8)
                assert proc.returncode == 0 and not err and out == (b"Y" if accept else b"N"), (out, err)
                return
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


def run(profile):
    writer = build(profile, "state")
    cuts = build(profile, "state", cuts=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        certificates(root)
        pem = (root / "ca.pem").read_bytes()
        key, signer = issuer(root, "first.key")
        other, successor = issuer(root, "rotated.key")
        first = Policy(10, signer, sign(key, pem, 10))
        second = Policy(11, signer, sign(key, pem, 11))
        replacement = Policy(12, successor, sign(other, pem, 12))
        crash_cases(writer, cuts, root, first, second)
        reject_cases(writer, root, first, second, key, replacement)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    run(parser.parse_args().profile)
