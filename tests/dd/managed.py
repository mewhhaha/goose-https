"""D9. Signed Debian policy and transfers through the real staged DD queue."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import ssl
import subprocess
import tempfile
import time

import active
from compare import expected_worker, payload
from distro import package
from native import build
from peer import closed, context, listener, serve
from persistent import connect
from reference import FIXED, PARTIAL, URL, build_reference, certificates, oracle
from slots import read, words, worker_pids
from test import REQUEST

RULE = b"fixture.test:8443\n"
MORE = RULE + b"other.test:8443\n"
TABLE = [(7, RULE), (8, RULE), (9, RULE)]
MISSING = {"error": "missing trust roots"}
CANCEL = {"error": "cancelled"}


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, check=True, capture_output=True).stdout


def issuer(directory, name):
    key = directory / name
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
    public = openssl("ec", "-in", key, "-pubout", "-conv_form", "uncompressed", "-outform", "DER")
    assert public[-65] == 4
    return key, base64.b64encode(public[-65:]).decode()


def sign(key, pem, epoch, table=TABLE, first=None, end=None):
    now = int(time.time())
    first = now - 30 if first is None else first
    end = now + 600 if end is None else end
    message = b"DDCAv01\n" + struct.pack("<4q", epoch, first, end, len(table))
    for realm, rules in table:
        message += struct.pack("<2q", realm, len(rules)) + rules
    message += pem
    der = openssl("dgst", "-sha256", "-sign", key, data=message)
    return bytes([len(der)]) + der + message


def publish(grant, data):
    pending = grant / "next"
    pending.write_bytes(data)
    pending.replace(grant / "managed.bin")


class Controller:
    def __init__(self, stack, binary, grant, key, floor=10, observed=None, guard=None):
        self.events = []
        for _ in range(17):
            fd = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
            stack.callback(os.close, fd)
            self.events.append(fd)
        self.sock = stack.enter_context(listener())
        pipe, child = socket.socketpair()
        self.pipe = stack.enter_context(pipe)
        stack.enter_context(child)
        self.pipe.settimeout(9)
        # A D21 launcher supplies a fixed, attested sample. Never renew
        # it with wall time. Direct D9 fixtures can drive their own clock.
        self.attested = observed
        observed = int(time.time()) if observed is None else observed
        command = [binary, "--allow-files", grant, "--", grant, str(floor), key,
                   str(self.sock.getsockname()[1]), "25000", str(observed), "goose-managed",
                   *map(str, self.events)]
        extra = [] if guard is None else [guard.stdout.fileno()]
        command.extend(map(str, extra))
        self.proc = stack.enter_context(subprocess.Popen(
            command, pass_fds=self.events+extra, stdin=child, stdout=child, stderr=subprocess.PIPE))
        stack.callback(lambda: self.proc.kill() if self.proc.poll() is None else None)
        child.close()
        self.binary = binary
        self.pids = []
        self.pending = {}
        self.serial = self.credits = 0

    def advance(self, epoch, data, accept=True):
        self.pipe.sendall(b"u\0\0" + struct.pack("<q", epoch) + hashlib.sha256(data).digest())
        got = words(self.pipe, 2)
        assert got == (int(accept), len(self.pending)), got

    def submit(self, realm=7, rules=RULE, url=URL, accept=True, sample=None):
        pay = payload(url).encode()
        if sample is None:
            sample = self.attested if self.attested is not None else int(time.time())
        self.pipe.sendall(bytes([ord("s"), realm, 0]) +
                          struct.pack("<IIq", len(rules), len(pay), sample) + rules + pay)
        seq, count = words(self.pipe, 2)
        if accept:
            self.serial += 1
            assert seq == self.serial
            self.pending[seq] = realm
        else:
            assert seq == 0
        assert count == len(self.pending)
        return seq

    def cancel(self, realm, seq):
        self.pipe.sendall(bytes([ord("c"), realm, seq]))
        assert words(self.pipe, 1) == (len(self.pending),)

    def abort(self, realm):
        self.pipe.sendall(bytes([ord("x"), realm, 0]))
        assert words(self.pipe, 1) == (len(self.pending),)

    def wait(self, count=1):
        while self.credits < count:
            assert select.select([self.events[0]], [], [], 8)[0], self.proc.poll()
            self.credits += os.eventfd_read(self.events[0])

    def finish(self, expected, serial=None, worker=None):
        self.wait()
        self.credits -= 1
        self.pipe.sendall(b"f\0\0")
        seq, realm, slot, lane, size = words(self.pipe, 5)
        assert (serial is None or seq == serial) and self.pending.pop(seq) == realm
        assert slot < 16 and lane < 4 and (worker is None or worker == lane)
        assert size <= 61440 and (size == 0) == (expected is None)
        result = json.loads(read(self.pipe, size)) if size else None
        assert words(self.pipe, 1) == (len(self.pending),)
        assert result == expected, (seq, lane, result, expected)
        return lane

    def quiet(self):
        assert not select.select([self.sock], [], [], 0)[0], "unexpected TCP connection or replay"

    def descriptors(self, count):
        self.pids = worker_pids(self.binary, self.proc.pid)
        for pid in self.pids:
            fds = list((Path("/proc") / pid / "fd").iterdir())
            assert len(fds) == count, (pid, fds)

    def stop(self):
        self.pipe.shutdown(socket.SHUT_WR)
        assert not self.pipe.recv(1)
        assert self.proc.wait(timeout=6) == 0 and not self.proc.stderr.read()
        self.quiet()
        assert all(not Path("/proc", pid).exists() for pid in self.pids)


def post(peer, target=None):
    expected = REQUEST.replace(b"Connection: close\r\n", b"")
    if target:
        expected = expected.replace(b"/check?q=1", target)
    assert read(peer, len(expected)) == expected


def retired(peer):
    closed(peer)
    peer.close()


def isolation(ctrl, directory, expected, successor):
    # Keep three workers busy so every subsequent assignment and receipt
    # below must belong to the same actual worker. No scheduler assumptions.
    held = []
    for _ in range(3):
        ctrl.submit(9)
        raw, _ = ctrl.sock.accept()
        raw.settimeout(6)
        held.append(raw)
    ctrl.advance(11, successor, accept=False)  # publication requires a drain
    lane = None

    def ok(realm=7, current=None, target=None, cert="leaf"):
        nonlocal lane
        url = URL if not target else "https://fixture.test:8443" + target.decode()
        seq = ctrl.submit(realm, url=url)
        peer = connect(ctrl.sock, context(directory, cert)) if current is None else current
        post(peer, target)
        peer.sendall(FIXED)
        lane = ctrl.finish(dict(expected, url=url), seq, lane)
        ctrl.quiet()
        return peer

    a = ok(cert="chain")
    ok(current=a)
    b = ok(8)
    retired(a)
    ok(8, b)
    other = ok(8, target=b"/another")
    retired(b)
    ok(8, other, b"/another")
    seq = ctrl.submit(8, rules=MORE)  # still permits the URL, but unsigned
    ctrl.finish(MISSING, seq, lane)
    retired(other)
    ctrl.quiet()
    seq = ctrl.submit(6)
    ctrl.finish(MISSING, seq, lane)
    denied = ctrl.submit(7, url="https://blocked.test/path")
    ctrl.finish({"error": "destination not allowed by egress_allow_hosts"}, denied, lane)
    ctrl.quiet()

    peer = ok()
    seq = ctrl.submit()
    post(peer)
    peer.sendall(FIXED[:-1])
    ctrl.cancel(8, seq)  # wrong realm
    ctrl.cancel(7, seq - 1)  # recycled slot
    peer.sendall(b"y")
    ctrl.finish(expected, seq, lane)
    seq = ctrl.submit()
    post(peer)
    peer.sendall(PARTIAL)
    ctrl.cancel(7, seq)
    ctrl.cancel(7, seq)
    ctrl.finish(CANCEL, seq, lane)
    retired(peer)
    ctrl.quiet()

    busy = ok()
    seq = ctrl.submit()
    post(busy)
    queued = ctrl.submit(9)
    ctrl.cancel(9, queued)
    busy.sendall(FIXED)
    ctrl.finish(expected, seq, lane)
    ctrl.finish(CANCEL, queued, lane)
    retired(busy)
    ctrl.quiet()

    late = ok()
    seq = ctrl.submit()
    post(late)
    late.sendall(FIXED)
    ctrl.wait()
    ctrl.cancel(7, seq)
    ctrl.finish(CANCEL, seq, lane)
    retired(late)
    seq = ctrl.submit(8)
    orphan = connect(ctrl.sock, context(directory))
    post(orphan)
    orphan.sendall(FIXED)
    ctrl.wait()
    ctrl.abort(8)
    ctrl.finish(None, seq, lane)  # controller metadata only, no JS delivery
    retired(orphan)
    ctrl.submit(8, accept=False)
    ctrl.quiet()
    peer = ok()
    print("ok staged DD js_pump drops an invalidated instance and revokes its parked lease")

    # A task queued before the previous result is collected has no receipt.
    seq = ctrl.submit()
    post(peer)
    peer.sendall(FIXED)
    ctrl.wait()
    following = ctrl.submit()
    ctrl.finish(expected, seq, lane)
    next_peer = connect(ctrl.sock, context(directory))
    retired(peer)
    post(next_peer)
    next_peer.sendall(FIXED)
    ctrl.finish(expected, following, lane)
    ctrl.quiet()

    # Complete all three original transfers. Each parked worker owns one
    # connection, and each now has a distinct acknowledged generation.
    old = [next_peer]
    lanes = {lane}
    for raw in held:
        peer = context(directory).wrap_socket(raw, server_side=True)
        post(peer)
        peer.sendall(FIXED)
        lanes.add(ctrl.finish(expected))
        old.append(peer)
    assert lanes == set(range(4))
    print("ok same-lane reuse, realm, policy and target isolation, cancellation, late and missing receipts")
    return old


def check(binary, directory):
    files, parts, _ = package()
    inventory = {"mozilla/" + path.name: data for path, data in zip(files, parts, strict=True)}
    inventory[active.ADDITION] = (directory / "ca.pem").read_bytes()
    bundles = []
    for name, disabled in (("enabled", set()), ("removed", {active.ADDITION})):
        root = directory / name
        certs = active.generate(root, inventory, disabled)
        assert active.select(root, inventory) == "goose-debian"
        bundles.append((certs / active.BUNDLE).read_bytes())
    pem, removed = bundles
    (directory / "policy.pem").write_bytes(pem)
    expected = expected_worker(oracle(directory, FIXED, roots="policy"))
    (directory / "policy.pem").write_bytes(removed)
    assert oracle(directory, FIXED, roots="policy", reject=True).status == -1
    key, trusted = issuer(directory, "publisher.key")
    other, _ = issuer(directory, "different.key")
    grant = directory / "publication"
    grant.mkdir()
    initial = sign(key, pem, 10)
    successor = sign(key, pem, 11, [(7, MORE), (8, RULE), (9, RULE)])
    publish(grant, initial)

    with ExitStack() as stack:
        ctrl = Controller(stack, binary, grant, trusted)
        ctrl.submit(accept=False)
        ctrl.advance(9, initial, False)
        ctrl.advance(10, initial)
        old = isolation(ctrl, directory, expected, successor)
        ctrl.descriptors(22)
        publish(grant, successor)
        ctrl.advance(11, successor)
        assert all(not Path("/proc", pid).exists() for pid in ctrl.pids)
        for peer in old:
            retired(peer)
        # Each worker gets a matching request for its previous realm,
        # but a new signed generation. All four must reconnect.
        for realm in (7, 9, 9, 9):
            ctrl.submit(realm, rules=MORE if realm == 7 else RULE)
        fresh = [connect(ctrl.sock, context(directory)) for _ in range(4)]
        lanes = set()
        for peer in fresh:
            post(peer)
            peer.sendall(FIXED)
            lanes.add(ctrl.finish(expected))
        assert lanes == set(range(4))
        ctrl.quiet()
        ctrl.advance(10, initial, False)
        ctrl.advance(11, successor, False)
        publish(grant, initial)
        ctrl.finish(MISSING, ctrl.submit(9))
        ctrl.quiet()
        removal = sign(key, removed, 12)
        publish(grant, removal)
        ctrl.advance(12, removal)
        for peer in fresh:
            retired(peer)
        for _ in range(4):
            ctrl.submit(9)
        # Hold all four connections through accept to force every worker
        # to discard its old generation before validating the removed root.
        class Accepted:
            def __init__(self):
                self.pair = ctrl.sock.accept()

            def accept(self):
                return self.pair

        attempts = [Accepted() for _ in range(4)]
        for attempt in attempts:
            serve(attempt, context(directory), FIXED, reject=True)
            ctrl.finish({"error": "TLS verification or handshake failed"})
        ctrl.quiet()
        ctrl.descriptors(21)
        print("ok signed policy change, drain barrier, rollback refusal, four-worker root removal")
        now = int(time.time())
        for epoch, bad in enumerate((
                sign(other, pem, 13), sign(key, pem, 14, end=now-1),
                sign(key, pem, 15, first=now+300), sign(key, pem, 16, end=now+86401),
                sign(key, pem, 17, [(7, RULE), (7, MORE)]),
                sign(key, pem, 18, [(7, RULE), (8, b"*\n")]),
                sign(key, pem + b"junk", 19), sign(key, pem, 20)[:-12],
                sign(key, pem, 21) + b"\n", bytes(1048577),
                sign(key, pem, 2000)), 13):
            publish(grant, bad)
            ctrl.advance(epoch, bad)
            ctrl.finish(MISSING, ctrl.submit())
            ctrl.quiet()
        valid = sign(key, pem, 24)
        ctrl.advance(24, valid)
        publish(grant, sign(key, removed, 24))
        ctrl.finish(MISSING, ctrl.submit())
        (grant / "managed.bin").unlink()
        ctrl.finish(MISSING, ctrl.submit())
        ctrl.quiet()
        publish(grant, valid)
        # Let a verified publication expire between the ClientHello and
        # server flight. No encrypted HTTP request may reach the peer.
        expires = int(time.time()) + 4
        brief = sign(key, pem, 25, end=expires)
        publish(grant, brief)
        ctrl.advance(25, brief)
        seq = ctrl.submit()
        raw, _ = ctrl.sock.accept()
        with raw:
            raw.settimeout(6)
            assert raw.recv(1, socket.MSG_PEEK) == b"\x16"
            time.sleep(max(0, expires + 0.1 - time.time()))
            try:
                with context(directory).wrap_socket(raw, server_side=True) as peer:
                    closed(peer)
            except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                pass
        ctrl.finish({"error": "authorization expired"}, seq)
        ctrl.quiet()
        ctrl.descriptors(21)
        print("ok signed deadline crossed during handshake, zero HTTP and no replay")
        restored = sign(key, pem, 26)
        publish(grant, restored)
        ctrl.advance(26, restored)
        # Fill the queue with three uncollected leases, one live request
        # and twelve pending tasks. Revocation must unblock every lane
        # before joining, without connecting for any queued cancellation.
        for _ in range(4):
            ctrl.submit()
        outstanding = [connect(ctrl.sock, context(directory)) for _ in range(4)]
        for peer in outstanding:
            post(peer)
        for peer in outstanding[:3]:
            peer.sendall(FIXED)
        outstanding[3].sendall(PARTIAL)
        ctrl.wait(3)
        for _ in range(12):
            ctrl.submit()
        ctrl.submit(accept=False)
        ctrl.descriptors(22)
        ctrl.stop()
        for peer in outstanding:
            retired(peer)
        print("ok full managed queue shutdown, three parked leases, one active and twelve queued")
        print("ok bad signature, wrong signer, clock, pin, malformed and missing publications, recovery, shutdown")

    publish(grant, valid)
    for missing, floor in [("-", 10), (trusted, 0)]:
        with ExitStack() as stack:
            ctrl = Controller(stack, binary, grant, missing, floor)
            ctrl.advance(24, valid, accept=bool(floor))
            if floor:
                ctrl.finish(MISSING, ctrl.submit())
            else:
                ctrl.submit(accept=False)
            ctrl.stop()
    print("ok missing signer and rollback floor fail closed")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    parser.add_argument("--public-verify", action="store_true", help="evaluate the P-256 0.9.5 public verifier")
    options = parser.parse_args()
    binary = build(options.profile, "dd_managed", public_verify=options.public_verify)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        check(binary, directory)
