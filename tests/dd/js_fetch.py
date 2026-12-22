"""Closed DD fetch fixtures. All DNS and TLS addresses are IPv4 loopback."""
import argparse
import base64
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

from evp import vectors
from fencing import pause
from js_build import build
from managed import RULE, issuer, sign
from native import build as compile_worker
from peer import listener, context, closed, serve
from persistent import connect
from reference import certificates, FIXED, GZIP, PARTIAL, REDIRECT, negotiation
from restart import Policy, Supervisor, provision
from slots import read, worker_pids

URL = "https://fixture.test:8443/check?q=1"


class Js:
    marker = "dd-review-v1"
    slots = 1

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
        self.children = []
        self.budget = budget/1000
        cmd = [binary, "--allow-files", grant, "--", grant, str(self.dns.getsockname()[1]),
               key, str(self.sock.getsockname()[1]), str(budget), str(observed),
               "goose-managed", self.marker, *map(str, events), str(watch)]
        self.buffer = bytearray()
        self.start(stack,cmd,dict(env={},pass_fds=(*events,watch),stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,bufsize=0))

    def start(self,stack,cmd,options):
        self.proc = stack.enter_context(subprocess.Popen(cmd,**options))
        stack.callback(lambda: self.proc.kill() if self.proc.poll() is None else None)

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
        self.children = worker_pids(self.proc.args[0],self.proc.pid,self.slots)
        self.isolate = self.children[0]

    def command(self, op, seq):
        assert self.proc.stdin.write(op+bytes([seq])) == 2

    def fetch(self, seq):
        self.command(b"f",seq)

    def result(self):
        return json.loads(self.line())

    def expect(self, seq, *, body=None, length=None, error=None, aborted=False):
        if error:
            expected = dict(id=seq, error=error, aborted=aborted)
        else:
            expected = dict(id=seq, status=200, url=URL, value=None, encoding=None,
                            length=length, bytes=list(body))
        result = self.result()
        assert result == expected, (result, expected)

    def cancel(self, seq, slot):
        self.command(b"c",seq)
        self.expect(seq,error="The operation was aborted.",aborted=True)
        # JS can reject a promise before its worker is done. Check the
        # actual descriptor without consuming the scheduler's event.
        assert select.select([self.events[slot]],[],[],1)[0], slot

    def stats(self, seq, active=0):
        until = time.monotonic()+5
        while True:
            self.command(b"s",0)
            data = self.result()
            assert isinstance(data,list) and time.monotonic() < until, data
            if data == [seq,active,active,0]:
                break
            time.sleep(0.01)
        self.quiet()

    def quiet(self):
        assert not select.select([self.sock,self.dns],[],[],0)[0], "unexpected DNS, TLS or replay"

    def stop(self):
        assert self.proc.wait(timeout=5) == 0
        assert not self.buffer and not self.proc.stdout.read()
        assert self.children and all(not Path("/proc",pid).exists() for pid in self.children)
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

    def resolve(self, address="127.0.0.1", corrupt=None):
        conn, request = self.question()
        with conn:
            response = (request[:2]+struct.pack("!5H",0x8400,1,1,0,0)+request[12:]+
                        struct.pack("!HHHIH",0xc00c,1,1,0,4)+socket.inet_aton(address))
            frame = struct.pack("!H",len(response))+response
            if corrupt is not None:
                # Frame length, transaction, question, answer or short EOF.
                frame = bytearray(frame)
                if corrupt == -1:
                    frame.pop()
                else:
                    frame[corrupt] ^= 1
                conn.sendall(frame)
                return
            conn.sendall(frame[:5])
            conn.sendall(frame[5:])

    def request(self, root):
        self.resolve()
        return self.accept_post(root)

    def accept_post(self,root):
        peer = connect(self.sock,context(root))
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = peer.recv(1024)
            assert chunk
            data.extend(chunk)
        head, _, body = bytes(data).partition(b"\r\n\r\n")
        assert head.startswith(b"POST /check?q=1 HTTP/1.1\r\n"),head
        assert b"host: fixture.test:8443" in head.lower() and b"x-test: goose" in head.lower(),head
        negotiation(head)
        assert body+read(peer,3-len(body)) == b"a\0b"
        return peer


def wrong_hostname(root):
    # Same issuer, key and CN as the valid leaf, different SAN.
    config = (root/"ca.cnf").read_text().replace("DNS:fixture.test","DNS:other.test")
    (root/"other.cnf").write_text(config)
    subprocess.run(["openssl","ca","-batch","-config","other.cnf","-in","leaf.csr","-days","1",
                    "-notext","-out","other.pem"],cwd=root,check=True,capture_output=True)
    check = ["openssl","verify","-CAfile","ca.pem","-purpose","sslserver","-verify_hostname"]
    subprocess.run(check+["other.test","other.pem"],cwd=root,check=True,capture_output=True)
    bad = subprocess.run(check+["fixture.test","other.pem"],cwd=root,capture_output=True)
    assert bad.returncode and b"error 62" in bad.stderr, bad


def deadlines(js, root):
    workers = [int(pid) for pid in js.children if pid != js.isolate]
    assert len(workers) == 4
    # Stop only the workers. A job left in the real queue must not
    # initiate DNS when workers resume after its absolute deadline.
    with ExitStack() as hold:
        pause(hold,workers)
        js.fetch(25)
        js.stats(26,1)
        time.sleep(js.budget+.08)
    js.expect(25,error="timeout")
    js.stats(26)
    js.fetch(26)
    conn, _ = js.question()
    with conn:
        js.expect(26,error="timeout")
        closed(conn)
    js.stats(27)
    js.fetch(27)
    with js.request(root) as peer:
        peer.sendall(PARTIAL)
        js.expect(27,error="timeout")
        closed(peer)
    js.stats(28)
    # Hold the parent while the worker receives a complete valid response
    # and closes the TLS connection. A late success must never reach JS.
    js.fetch(28)
    with js.request(root) as peer:
        with ExitStack() as hold:
            pause(hold,[js.proc.pid])
            peer.sendall(FIXED)
            closed(peer)
            time.sleep(js.budget+.08)
        js.expect(28,error="timeout")
    js.stats(29)
    print("DD JS fetch deadlines at dequeue, DNS, partial response and delayed delivery",flush=True)


def webcrypto(js):
    answers = {label:value.hex() for label,_,_,value,_ in vectors()}
    hashes, kdfs, gcm = [], [], []
    for name in ("SHA-1","SHA-256","SHA-384","SHA-512"):
        hashes.extend([answers[name],answers["HMAC "+name+" 20"],True,False])
        kdfs.extend([answers["PBKDF2 "+name+" 20"],
                     "OperationError" if name=="SHA-1" else answers["HKDF "+name+" 42"]])
    for n in ("16","32"):
        gcm.extend([answers["GCM "+n+" 16 seal"],"00"*16,"OperationError","00"*16,
                    "OperationError","OperationError",answers["GCM "+n+" 0 seal"][:24],""])
    errors = ["InvalidAccessError","InvalidAccessError","NotSupportedError",
              *["OperationError"]*7,answers["PBKDF2 SHA-256 20"],*[True]*6]
    for seq,expected in enumerate((hashes,kdfs,gcm,errors,["ok"]*32+["OperationError"],
                                   [answers["SHA-256"]]),1):
        js.command(b"k",seq)
        result = js.result()
        assert result == dict(id=seq,results=expected), result
        js.stats(0)
    print("DD JS WebCrypto digest, sign/verify, deriveBits, GCM, key isolation, exceptions and turn limit",flush=True)


def revoked_crypto(host, policy):
    assert host.activate(policy)
    js = host.running
    js.children = [js.isolate]
    with ExitStack() as hold:
        pause(hold,[int(js.isolate)])
        js.command(b"k",2)
        js.command(b"s",0)
        assert js.result() == [0,0,0,1]
        host.guard.stdin.close()
        assert host.guard.wait(timeout=2) == 0
    host.drain()
    print("DD JS revoked queued crypto work, no delivery or egress, isolate joined",flush=True)


class Realms(Js):
    marker = "dd-realms-v1"
    slots = 2


def realms(writer, binary):
    oracle = Path(__file__).with_name("realm_stock.mjs")
    stock = json.loads(subprocess.check_output(["node",oracle],timeout=10))
    # Only long IVs and HKDF SHA-1 remain narrower than Node.
    assert stock["limited"] == ["accepted"]*3
    stock["limited"][1:] = ["OperationError"]*2
    expected = ["empty","imported","empty","imported","first","second","send",
                "hash","derive","aes","errors","limited","empty","second","imported","first",
                "first","second","empty","empty","imported","second","empty","imported","first","second","send"]
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        certificates(root)
        key, public = issuer(root,"sign.key")
        policy = Policy(10,public,sign(key,(root/"ca.pem").read_bytes(),10,table=[(7,RULE)]))
        services = provision(stack,root,policy)
        def launch(*args, **kw):
            return Realms(*args, **kw, budget=2500)
        host = Supervisor(stack,root,writer,binary,services,controller=launch)
        next_policy = Policy(11,public,sign(key,(root/"ca.pem").read_bytes(),11,table=[(7,RULE)]))
        for assignment in (policy,next_policy):
            if assignment is next_policy:
                services.approve(assignment)
            assert host.activate(assignment)
            js = host.running
            assert js.proc.stdin.write(b"+") == 1
            seen = set()
            for seq in range(1,len(expected)+1):
                data = js.result()
                i = data["id"]
                assert i not in seen and (seq == i or (17 <= i <= 19 and 17 <= seq <= 19)),data
                seen.add(i)
                response = data["response"]
                assert response.get("status") == 200,data
                value = json.loads(base64.b64decode(response["body_b64"],validate=True))
                name = expected[i-1]
                assert value == stock[name],(i,name,value,stock[name])
            assert js.line() == b"done"
            js.children += worker_pids(binary,js.proc.pid,2)
        assert not host.activate(policy) and host.running is None
        assert (host.state/"current").read_bytes() == services.head()
        print("DD JS modules matched Node WebCrypto including AES-128/256-GCM, rejected long IVs and HKDF SHA-1",flush=True)
        print("DD service key denial, 27 replies per epoch, abort, slot saturation, publish during result, rollback, join, stale epoch denied",flush=True)


def cases(writer, binary):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        certificates(root)
        wrong_hostname(root)
        key, public = issuer(root,"sign.key")
        policy = Policy(10,public,sign(key,(root/"ca.pem").read_bytes(),10,table=[(7,RULE)]))
        services = provision(stack,root,policy)
        def launch(*args, **kw):
            return Js(*args, **kw, budget=2500)
        host = Supervisor(stack,root,writer,binary,services,controller=launch)
        assert host.activate(policy)
        js = host.running
        webcrypto(js)
        js.fetch(1)
        with js.request(root) as peer:
            peer.sendall(b"HTTP/1.1 103 Early Hints\r\nX-Result: hidden\r\n\r\n"
                         b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\nX-Result: ok\r\n\r\na\0b")
            result = js.result()
            assert result == dict(id=1,status=201,url=URL,value="ok",encoding=None,
                                  length="3",bytes=[97,0,98]), result
        js.children = worker_pids(binary,js.proc.pid,5)
        js.stats(1)
        js.fetch(2)
        with js.request(root) as peer:
            peer.sendall(GZIP)
            js.expect(2,body=b"zipped")
        js.fetch(3)
        with js.request(root) as peer:
            peer.sendall(REDIRECT)
            js.expect(3,error="destination not allowed by egress_allow_hosts")
        js.stats(4)  # Redirect submitted a new job. Its destination was denied before DNS.
        print("DD JS fetch POST, 103 then 201, binary body, gzip and redirect policy", flush=True)

        js.fetch(4)
        js.resolve("127.0.0.2")
        js.expect(4,error="address policy rejected")
        for seq, index in enumerate((1,2,4,9,15,35,43,-1),5):
            js.fetch(seq)
            js.resolve(corrupt=index)
            js.expect(seq,error="address policy rejected")
            js.quiet()
        js.stats(13)
        for seq, name in enumerate(("bad_sig","wrong_eku","expired","other"),13):
            js.fetch(seq)
            js.resolve()
            serve(js.sock,context(root,name),b"",reject=True)
            js.expect(seq,error="TLS verification or handshake failed")
        js.stats(17)
        print("DD JS fetch rejected address drift, eight malformed DNS and bad signature, EKU, expiry and SAN",flush=True)
        js.fetch(17)
        conn, _ = js.question()
        with conn:
            js.cancel(17,0)
            closed(conn)
        js.stats(18)
        with ExitStack() as peers:
            pending = {}
            for seq in range(18,22):
                js.fetch(seq)
                pending[seq] = peers.enter_context(js.request(root))
            js.fetch(22)
            js.stats(23,5)
            js.cancel(22,4)
            js.stats(23,5)
            js.cancel(18,0)
            closed(pending[18])
            js.stats(23,3)
            for seq in (21,19,20):
                pending[seq].sendall(FIXED)
                js.expect(seq,body=b"x\0y",length="3")
        js.stats(23)
        print("DD JS fetch DNS, active and queued abort, four busy workers and slot retirement",flush=True)
        js.fetch(23)
        with js.request(root) as peer:
            peer.sendall(PARTIAL)
        js.expect(23,error="incomplete response")
        js.fetch(24)
        with js.request(root) as peer:
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 47000\r\n\r\n"+b"a"*47000)
            js.expect(24,error="result exceeds queue limit")
        js.stats(25)
        deadlines(js,root)
        from dns_cases import cases as dns_cases
        js.fetch(dns_cases(js,root))
        with js.request(root) as peer:
            peer.sendall(PARTIAL)
            host.drain()
            closed(peer)
        revoked_crypto(host,policy)
        print("DD JS fetch truncated body, return bound, revocation, join and no replay",flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast","release"),required=True)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--registered", type=Path, help="Disposable D33 executable with the test observer")
    source.add_argument("--public-verify", action="store_true",
                        help="test the alternative public P-256 verifier in the staged JS fetch host")
    args = parser.parse_args()
    writer = compile_worker(args.profile,"admission")
    if args.registered:
        realms(writer,args.registered)
    cases(writer, args.registered or build(args.profile, public_verify=args.public_verify))
