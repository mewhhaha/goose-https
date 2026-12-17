"""Disposable independent provisioners. No network listeners or signing keys."""
import errno
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

from broker_store import CUTS, Store

HEADER = 72
SIZE = 121
PAIR = socket.AF_UNIX, socket.SOCK_SEQPACKET


def number(record, offset):
    return struct.unpack_from("<q", record, offset)[0]


class Fence:
    """One serialized state machine per scope. No takeover by timeout."""
    def __init__(self, scope, store):
        self.scope = scope
        self.store = store
        self.live = self.ticket = None
        self.partitioned = False
        self.last = None

    def claim(self, channel, ttl, fault):
        with channel:
            channel.settimeout(3)
            packet = channel.recv(512)
            if not packet:
                return
            assert len(packet) == HEADER+153 and packet[:8] == b"DDAUTH1F"
            state = self.store.state
            if packet[8:40] != self.scope or state.owner or packet[HEADER:] != self.ticket:
                return
            state.serial += 1
            state.owner = self.ticket[-32:] + struct.pack("<q", state.serial)
            self.ticket = None
            self.store.commit(b"F")
            self.live = channel.dup()
            self.partitioned = False
            reply = packet + struct.pack("<qq", state.serial, ttl)
            # Deliberate invalid confirmations. Even a lost grant remains
            # fenced until an external decision, never an automatic retry.
            if fault == "replay":
                reply = self.last
            elif fault == "mismatch":
                reply = reply[:HEADER]+bytes([reply[HEADER]^1])+reply[HEADER+1:]
            self.last = reply
            channel.sendall(reply)

    def revoke(self, op):
        self.store.commit(op)
        self.ticket = None
        if self.live and (op == b"D" or not self.partitioned):
            self.live.close()
            self.live = None

    def release(self, owner):
        if self.store.state.owner != owner:
            return b"N"
        self.store.state.owner = None
        self.revoke(b"D")
        return b"Y"


def service(admin, role, path=None):
    initial = admin.recv(512)
    scope, record = initial[:32], initial[32:]
    assert len(scope) == 32 and len(record) in (0, SIZE)
    if role == "policy":
        store = Store(path, scope, record)
        state = store.state
        fence = Fence(scope, store)
    else:
        assert role == "time" and record.startswith(b"DDSTv01\n")
        floor = number(record, 113)
    history = {}
    admin.sendall(b"Y")
    while True:
        cmd, handles, flags, _ = socket.recv_fds(admin, 512, 1)
        assert not flags
        if not cmd:
            return
        if cmd[:1] == b"F":
            assert role == "policy" and len(handles) == 1
            fence.claim(socket.socket(fileno=handles[0]), number(cmd, 1), cmd[9:].decode())
            continue
        if cmd[:1] != b"X":
            assert not handles and role == "policy"
            if cmd[:1] == b"K":
                op, phase = cmd[1:2], cmd[2:].decode()
                assert op in (b"F", b"V", b"D") and phase in CUTS
                store.fault = (op, phase)
                admin.sendall(b"Y")
            elif cmd == b"Q":
                admin.sendall(state.current)
            elif cmd[:1] == b"D":
                assert len(cmd) == 41
                admin.sendall(fence.release(cmd[1:]))
            elif cmd == b"B":
                assert state.owner
                fence.partitioned = True
                admin.sendall(b"Y")
            elif cmd == b"V":
                state.approved = None
                fence.revoke(cmd[:1])
                admin.sendall(b"Y")
            elif cmd == b"R":
                # Explicit, independent recovery after a lost commit request.
                # Never inspect the launcher's directory.
                assert state.pending
                state.current, state.pending = state.pending, None
                store.commit(b"R")
                admin.sendall(state.current)
            else:
                assert cmd[:1] == b"A" and len(cmd) == 114
                epoch = number(cmd, 9)
                if state.pending or epoch <= state.highest:
                    admin.sendall(b"N")
                    continue
                state.highest, state.approved = epoch, cmd[1:]
                fence.revoke(cmd[:1])
                admin.sendall(b"Y")
            continue
        assert len(handles) == 1
        fault = cmd[1:].decode()
        with socket.socket(fileno=handles[0]) as channel:
            channel.settimeout(8)
            if fault == "offline":
                continue
            try:
                challenge = None
                for op in ([b"T"] if role == "time" else [b"P", b"C"]):
                    request = channel.recv(512)
                    if not request:
                        break
                    assert request.startswith(b"DDAUTH1" + op)
                    header, body = request[:HEADER], request[HEADER:]
                    if header[8:40] != scope:
                        break
                    assert len(header) == HEADER
                    if op == b"T":
                        assert not body
                        now = int(time.time())
                        if now < floor:
                            break
                        floor = now
                        reply = struct.pack("<q", {"zero": 0, "stale": now-61, "future": now+90,
                                                   "rollback": now-15}.get(fault, now))
                    elif op == b"P":
                        assert len(body) == SIZE
                        if (state.owner or state.pending or body[:113] != state.approved
                                or number(body, 113) < number(state.current, 113)
                                or number(body, 8) < number(state.current, 8)):
                            break
                        # P is a barrier for unclaimed tickets. No old
                        # confirmation may escape a later uncertain commit,
                        # even for identical bytes in the same second.
                        fence.ticket = None
                        challenge = header[40:]
                        proposal = body
                        reply = state.current + proposal
                    else:
                        if (state.owner or header[40:] != challenge or body != state.current + proposal or state.pending
                                or proposal[:113] != state.approved):
                            break
                        if fault == "uncertain":
                            state.pending = proposal
                            store.commit(b"C")
                            break
                        state.current = proposal
                        store.commit(b"C")
                        fence.ticket = state.current + challenge
                        if fault == "lost":
                            break
                        reply = state.current
                    packet = header + reply
                    if fault == "replay-" + op.decode():
                        packet = history[op]
                    elif fault == "bad-" + op.decode():
                        packet = packet[:-1]+bytes([packet[-1]^1])
                    elif fault == "oversize":
                        packet += b"!"
                    elif fault == "short":
                        packet = packet[:-1]
                    elif fault == "scope":
                        packet = packet[:8]+bytes([packet[8]^1])+packet[9:]
                    elif fault == "stall":
                        assert not channel.recv(1)
                        break
                    history[op] = header + reply
                    assert channel.send(packet) == len(packet)
                else:
                    # Keep the capability live until the client acknowledges
                    # its last packet by closing the one-shot channel.
                    assert not channel.recv(1)
            except (BrokenPipeError, ConnectionResetError):
                pass


class Peer:
    def __init__(self, stack, role, scope, record, path=None, sync_error=None):
        self.checked = False
        parent, child = socket.socketpair(*PAIR)
        self.admin = stack.enter_context(parent)
        parent.settimeout(10)
        cmd = [sys.executable, "-B", __file__, role, *([path] if path else [])]
        if sync_error:
            assert role == "policy" and path
            cmd = ["strace", "-o", path.parent / (path.name+".trace"), "-yy",
                   "-e", "trace=fsync,renameat", f"--inject=fsync:error=EIO:when={sync_error}", *cmd]
        with child:
            self.proc = stack.enter_context(subprocess.Popen(cmd, stdin=child))
        stack.callback(self.stop)
        assert self.command(scope + record) == b"Y"

    def stop(self):
        self.admin.close()
        if self.checked:
            return
        try:
            assert self.proc.wait(timeout=5) == 0
        finally:
            if self.proc.poll() is None:
                self.proc.kill()

    def command(self, data):
        self.admin.sendall(data)
        reply = self.admin.recv(512)
        assert reply
        return reply

    def open(self, stack, fault, *, lease=None):
        client, server = socket.socketpair(*PAIR)
        stack.enter_context(client)
        client.setblocking(False)
        with server:
            op = b"X" if lease is None else b"F"+struct.pack("<q", lease)
            packet = op + fault.encode()
            assert socket.send_fds(self.admin, [packet], [server.fileno()]) == len(packet)
        return client.fileno()


class Provision:
    def __init__(self, stack, initial, sync_error=None):
        self.scope = os.urandom(32)
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))/"broker"
        self.directory.mkdir(mode=0o700)
        self.policy = Peer(stack, "policy", self.scope, initial, self.directory, sync_error)
        self.clock = Peer(stack, "time", self.scope, initial)

    def restart(self, stack, expected):
        assert self.policy.proc.wait(timeout=4) == expected
        self.policy.checked = True
        self.policy.admin.close()
        self.policy = Peer(stack, "policy", self.scope, b"", self.directory)

    def approve(self, assignment):
        assert self.policy.command(b"A"+assignment.record(0)[:113]) == b"Y"

    def head(self):
        return self.policy.command(b"Q")

    def reconcile(self):
        return self.policy.command(b"R")


if __name__ == "__main__":
    with socket.socket(fileno=0) as admin:
        try:
            service(admin, *sys.argv[1:])
        except (ValueError, OSError) as exc:
            if isinstance(exc, OSError) and exc.errno == errno.EIO:
                sys.exit(74)
            if isinstance(exc, (ValueError, BlockingIOError, FileNotFoundError)):
                sys.exit(78)
            raise
