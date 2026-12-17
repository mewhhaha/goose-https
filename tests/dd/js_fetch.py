"""Closed DD fetch fixtures. All DNS and TLS addresses are IPv4 loopback."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

from js_build import build
from managed import RULE, issuer, sign
from native import build as compile_worker
from peer import listener, context, closed
from persistent import connect
from reference import certificates
from restart import Policy, Supervisor, provision
from slots import read

URL = "https://fixture.test:8443/check?q=1"


class Js:
    def __init__(self, stack, binary, grant, key, floor, observed, guard, *, budget):
        self.sock = stack.enter_context(listener())
        self.dns = stack.enter_context(listener())
        events = []
        for _ in range(16):
            fd = os.eventfd(0, os.EFD_CLOEXEC | os.EFD_NONBLOCK)
            events.append(fd)
            stack.callback(os.close, fd)
        watch = guard.stdout.fileno()
        self.events = events
        cmd = [binary, "--allow-files", grant, "--", grant, str(self.dns.getsockname()[1]),
               key, str(self.sock.getsockname()[1]), str(budget), str(observed),
               "goose-managed", "0", *map(str, events), str(watch)]
        self.proc = stack.enter_context(subprocess.Popen(
            cmd, pass_fds=(*events,watch), stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0))
        stack.callback(lambda: self.proc.kill() if self.proc.poll() is None else None)
        self.buffer = bytearray()

    def line(self):
        until = time.monotonic()+8
        while b"\n" not in self.buffer:
            assert select.select([self.proc.stdout],[],[],max(0,until-time.monotonic()))[0], self.proc.poll()
            chunk = os.read(self.proc.stdout.fileno(),65536)
            assert chunk, ("early exit",self.proc.poll())
            self.buffer.extend(chunk)
        line, _, more = self.buffer.partition(b"\n")
        self.buffer = more
        return line

    def advance(self, epoch, blob):
        self.proc.stdin.write(struct.pack("<q",epoch)+sha256(blob).digest())
        assert self.line() == b"ready"

    def command(self, op, seq):
        assert self.proc.stdin.write(op+bytes([seq])) == 2

    def fetch(self, seq):
        self.command(b"f",seq)

    def result(self):
        return json.loads(self.line())

    def quiet(self):
        assert not select.select([self.sock,self.dns],[],[],0)[0], "unexpected DNS, TLS or replay"

    def stop(self):
        assert self.proc.wait(timeout=5) == 0
        assert not self.buffer and not self.proc.stdout.read()
        self.quiet()

    def question(self):
        assert select.select([self.dns,self.proc.stdout],[],[],5)[0]
        if select.select([self.proc.stdout],[],[],0)[0]:
            raise AssertionError(("unexpected JS result", self.line()))
        conn, _ = self.dns.accept()
        conn.settimeout(5)
        assert read(conn,2) == b"\0\x1e"
        request = read(conn,30)
        assert request[2:] == struct.pack("!5H",0,1,0,0,0) + b"\x07fixture\x04test\0"+struct.pack("!HH",1,1)
        return conn, request

    def resolve(self, address="127.0.0.1"):
        conn, request = self.question()
        with conn:
            response = (request[:2]+struct.pack("!5H",0x8400,1,1,0,0)+request[12:]+
                        struct.pack("!HHHIH",0xc00c,1,1,0,4)+socket.inet_aton(address))
            frame = struct.pack("!H",len(response))+response
            conn.sendall(frame[:5])
            conn.sendall(frame[5:])

    def request(self, root):
        self.resolve()
        peer = connect(self.sock,context(root))
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = peer.recv(1024)
            assert chunk
            data.extend(chunk)
        head, _, body = bytes(data).partition(b"\r\n\r\n")
        assert head.startswith(b"POST /check?q=1 HTTP/1.1\r\n"),head
        assert b"host: fixture.test:8443" in head.lower() and b"x-test: goose" in head.lower(),head
        assert body+read(peer,3-len(body)) == b"a\0b"
        return peer


def cases(writer, binary):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        certificates(root)
        key, public = issuer(root,"sign.key")
        policy = Policy(10,public,sign(key,(root/"ca.pem").read_bytes(),10,table=[(7,RULE)]))
        services = provision(stack,root,policy)
        def launch(*args, **kw):
            return Js(*args, **kw, budget=2500)
        host = Supervisor(stack,root,writer,binary,services,controller=launch)
        assert host.activate(policy)
        js = host.running
        js.fetch(1)
        with js.request(root) as peer:
            peer.sendall(b"HTTP/1.1 103 Early Hints\r\nX-Result: hidden\r\n\r\n"
                         b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\nX-Result: ok\r\n\r\na\0b")
            result = js.result()
            assert result == dict(id=1,status=201,url=URL,value="ok",encoding=None,
                                  length="3",bytes=[97,0,98]), result
        host.drain()
        print("DD JS fetch verified POST, 103 then 201, final headers and binary body", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast","release"),required=True)
    profile = parser.parse_args().profile
    cases(compile_worker(profile,"admission"),build(profile))
