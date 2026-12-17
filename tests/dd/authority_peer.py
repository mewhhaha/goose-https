"""Disposable independent provisioners. No network listeners, keys or disk access."""
import os
import socket
import struct
import subprocess
import sys
import time

HEADER = 72
SIZE = 121
PAIR = socket.AF_UNIX, socket.SOCK_SEQPACKET


def number(record, offset):
    return struct.unpack_from("<q", record, offset)[0]


def service(admin, role):
    initial = admin.recv(512)
    scope, current = initial[:32], initial[32:]
    assert len(initial) == 153 and current.startswith(b"DDSTv01\n")
    floor = number(current, 113)
    approved = current[:113]
    pending = None
    history = {}
    admin.sendall(b"Y")
    while True:
        cmd, handles, flags, _ = socket.recv_fds(admin, 512, 1)
        assert not flags
        if not cmd:
            return
        if cmd[:1] != b"X":
            assert not handles and role == "policy"
            if cmd == b"Q":
                admin.sendall(current)
            elif cmd == b"R":
                # Explicit, independent recovery after a lost commit request.
                # Never inspect the launcher's directory.
                assert pending and pending[:113] == approved
                current, pending = pending, None
                admin.sendall(current)
            else:
                assert cmd[:1] == b"A" and len(cmd) == 114 and not pending
                epoch = number(cmd, 9)
                assert epoch > number(current, 8) or cmd[1:] == current[:113]
                approved = cmd[1:]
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
                        if (pending or body[:113] != approved or number(body, 113) < number(current, 113)
                                or number(body, 8) < number(current, 8)):
                            break
                        challenge = header[40:]
                        proposal = body
                        reply = current + proposal
                    else:
                        if (header[40:] != challenge or body != current + proposal or pending
                                or proposal[:113] != approved):
                            break
                        if fault == "uncertain":
                            pending = proposal
                            break
                        current = proposal
                        if fault == "lost":
                            break
                        reply = current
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
    def __init__(self, stack, role, scope, record):
        parent, child = socket.socketpair(*PAIR)
        self.admin = stack.enter_context(parent)
        parent.settimeout(10)
        with child:
            self.proc = stack.enter_context(subprocess.Popen(
                [sys.executable, "-B", __file__, role], stdin=child))
        stack.callback(self.stop)
        assert self.command(scope + record) == b"Y"

    def stop(self):
        self.admin.close()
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

    def open(self, stack, fault):
        client, server = socket.socketpair(*PAIR)
        stack.enter_context(client)
        client.setblocking(False)
        with server:
            packet = b"X" + fault.encode()
            assert socket.send_fds(self.admin, [packet], [server.fileno()]) == len(packet)
        return client.fileno()


class Provision:
    def __init__(self, stack, initial):
        self.scope = os.urandom(32)
        self.policy = Peer(stack, "policy", self.scope, initial)
        self.clock = Peer(stack, "time", self.scope, initial)

    def approve(self, assignment):
        assert self.policy.command(b"A"+assignment.record(0)[:113]) == b"Y"

    def head(self):
        return self.policy.command(b"Q")

    def reconcile(self):
        return self.policy.command(b"R")


if __name__ == "__main__":
    with socket.socket(fileno=0) as admin:
        service(admin, sys.argv[1])
