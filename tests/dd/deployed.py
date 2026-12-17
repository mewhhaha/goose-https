"""D39 and D41–43. Signed deployment and rollback through the real DD listeners."""
import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import shutil
import sqlite3
import time
from contextlib import ExitStack, closing
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import select
import struct
import subprocess
import sys
import tempfile

import dns_cases
from fencing import PARTITION_MS, joined, replica
from js_fetch import Js, wrong_hostname
from managed import issuer
from assignments import release, row, signed
from native import build
from peer import context, closed, serve
from reference import certificates, GZIP, PARTIAL
from restart import Supervisor, provision

HERE = Path(__file__).resolve().parent


class Server(Js):
    marker = "dd-store-v1"

    def start(self, stack, cmd, options):
        self.public, self.private = live.free_port(), live.free_port()
        while self.public == self.private:
            self.private = live.free_port()
        self.token = secrets.token_hex(24)
        root = cmd[2]
        cmd[2] = cmd[4] = "."
        cmd.extend(["--bind-public-addr","127.0.0.1:"+str(self.public),
                    "--bind-private-addr","127.0.0.1:"+str(self.private),
                    "--private-token",self.token,"--data-dir","","--public-base-domain","example.com"])
        stack.enter_context(live.ev.adopt_orphans())
        self.proc = stack.enter_context(subprocess.Popen(cmd,cwd=root,start_new_session=True,
                                                        stderr=subprocess.PIPE,**options))
        stack.callback(live.ev.drain_group,self.proc)

    def advance(self, epoch, blob):
        self.epoch = epoch
        self.seq = 0
        assert self.proc.stdin.write(struct.pack("<q",epoch)+sha256(blob).digest()) == 40
        assert select.select([self.proc.stderr],[],[],15)[0]
        banner = self.proc.stderr.readline()
        assert banner.startswith(b"dd_server (Goose): public=http://127.0.0.1:"),banner
        for port in (self.public,self.private):
            assert live.ev.read(port,"healthz") == b'{"ok":true}'

    def stop(self):
        assert self.proc.wait(timeout=8) == 0
        assert live.ev.drain_group(self.proc) == 0
        assert not self.buffer and not self.proc.stdout.read() and not self.proc.stderr.read()
        self.quiet()

    def submitted(self,policy=7,active=None):
        epoch,assigned,instance,count,seq = map(int,self.line().split())
        self.seq += 1
        assert (epoch,assigned,seq) == (self.epoch,policy,self.seq)
        assert instance > 0 and 1 <= count <= 16
        if active is not None:
            assert count == active,(count,active)
        return instance

    def post(self,path,command):
        return live.api(self.private,self.token,path,command)["deployment_id"]

    def reject(self,path,command,status=401):
        with closing(http.client.HTTPConnection("127.0.0.1",self.private,timeout=5)) as c:
            headers = {"Authorization":"Bearer "+("wrong" if status==401 else self.token),
                       "Content-Type":"application/json"}
            c.request("POST",path,json.dumps(command).encode(),headers)
            response = c.getresponse()
            assert response.status == status,(response.status,response.read()[:100])
            response.read()

    def check(self,path,expected,worker="fixture"):
        value = json.loads(live.ev.read(self.public,path,host=worker+".example.com"))
        assert value == expected,(path,value,expected)
        self.quiet()

    def proxy(self,root,success,cert="leaf",address="127.0.0.1"):
        with live.ev.request(self.public,"proxy") as client:
            self.submitted()
            if address != "127.0.0.1":
                dns_cases.send(self,[dns_cases.record(),dns_cases.record(address)])
                expected = "address policy rejected"
            elif cert != "leaf":
                self.resolve()
                serve(self.sock,context(root,cert),b"",reject=True)
                expected = "TLS verification or handshake failed"
            else:
                dns_cases.send(self,[dns_cases.record(ttl=3600)])
                with self.accept_post(root) as peer:
                    peer.sendall(GZIP)
                expected = success
            with live.ev.response(client) as reply:
                value = json.loads(reply.read())
                assert value == expected,(value,expected)
        for pid in live.children(self.proc):
            assert not any(str(f.readlink()).startswith("socket:") for f in (Path("/proc")/pid/"fd").iterdir())
        self.quiet()


def deployment(version,name="fixture"):
    source = (HERE/"deployed.mjs").read_text()
    return dict(name=name,source="const VERSION = "+json.dumps(version)+";\n"+source,
                config=dict(public=True,bindings=[],cache=dict(enabled=False),egress_allow_hosts=["fixture.test:8443"]),
                temporary=False,assets=[],server_modules=[])


def reference(version):
    # The digest and signature are over the decoded entity body.
    code = """import assert from "node:assert/strict";
    assert.equal(process.version,"v24.22.3");
    assert.equal(process.versions.openssl,"3.5.9");
    const {default:worker} = await import("data:text/javascript;base64,"+process.argv[1]);
    for (const path of ["init","read"]) {
      console.log(await (await worker.fetch(new Request("https://worker.test/"+path))).text());
    }
    const bytes = new TextEncoder().encode("zipped");
    const {subtle} = crypto;
    async function importKey(v) {
      const utf8 = s => Buffer.from(s);
      const base = await subtle.importKey("raw",utf8(v),"HKDF",false,["deriveKey"]);
      return subtle.deriveKey({name:"HKDF",salt:utf8("salt"),info:utf8("test"),hash:"SHA-256"},
          base,{name:"HMAC",hash:"SHA-256",length:256},false,["sign"]);
    }
    const toHex = b => Buffer.from(b).toString("hex");
    console.log(JSON.stringify([version,200,"zipped",toHex(await subtle.digest("SHA-256",bytes)),
                                toHex(await subtle.sign("HMAC",await importKey(version),bytes))]));"""
    code = "const version = "+json.dumps(version)+";"+code
    data = base64.b64encode(deployment(version)["source"].encode()).decode()
    lines = subprocess.check_output(["node","--input-type=module","-e",code,data],timeout=10).splitlines()
    imported, mac, result = map(json.loads,lines)
    assert imported == "imported" and len(mac) == 64
    assert result[:4] == [version,200,"zipped",sha256(b"zipped").hexdigest()] and len(result[4]) == 64
    return mac,result


def run(writer,binary,root,stack):
    certificates(root)
    wrong_hostname(root)
    key, public = issuer(root,"sign.key")
    oversized = deployment("second")
    oversized["source"] += "\n//"+"x"*4096
    releases = [release(d) for d in (deployment("first"),deployment("second"),oversized)]
    policy = signed(key,public,(root/"ca.pem").read_bytes(),10,[row(7,"fixture",releases)])
    services = provision(stack,root,policy)
    def launch(*args, **kw):
        return Server(*args, **kw, budget=4000)
    host = Supervisor(stack,root,writer,binary,services,controller=launch)
    oracle = {v:reference(v) for v in ("first","second")}
    assert oracle["first"][0] != oracle["second"][0]

    def verify(version):
        server.check("version",version)
        server.check("read","empty")
        server.check("init","imported")
        server.check("read",oracle[version][0])
        server.proxy(root,oracle[version][1])
        print("PASS persisted JS",version,"fresh key, Node WebCrypto and verified HTTPS",flush=True)

    deploy = "/v1/deploy"
    rollback = "/v1/admin/rollback"
    assert host.activate(policy)
    server = host.running
    server.reject(deploy,deployment("first"))
    first = server.post(deploy,deployment("first"))
    verify("first")
    server.proxy(root,None,address="127.0.0.2")
    for cert in ("other","expired","bad_sig","wrong_eku"):
        server.proxy(root,None,cert=cert)
    server.reject(deploy,deployment("second"))
    # This pinned SQL provider cannot store an overflow deployment.
    # Failure must preserve both the warm heap and the persistent selection.
    server.reject(deploy,oversized,503)
    for field,value in (("name","other"),("source",deployment("second")["source"]+" "),
                        ("assets",[{"path":"/asset","content_base64":"YQ=="}])):
        server.reject(deploy,dict(deployment("second"),**{field:value}),400)
    for field,value in (("public",False),("egress_allow_hosts",["other.test:8443"])):
        changed = deployment("second")
        changed["config"][field] = value
        server.reject(deploy,changed,400)
    server.check("version","first")
    server.check("read",oracle["first"][0])
    second = server.post(deploy,deployment("second"))
    assert second != first
    verify("second")
    history = {first:deployment("first")["source"],second:deployment("second")["source"]}
    host.drain()
    live.stock(host.grant,second,history)
    assert host.activate(policy)
    server = host.running
    verify("second")
    command = dict(worker="fixture",deployment_id=first)
    server.reject(rollback,command)
    server.reject(rollback,dict(worker="other",deployment_id=first),404)
    server.check("read",oracle["second"][0])
    with live.ev.request(server.public,"proxy") as pending:
        server.submitted()
        with server.request(root) as tls:
            tls.sendall(PARTIAL)
            assert server.post(rollback,command) == first
            closed(tls)
        with live.ev.response(pending,500) as reply:
            assert b"deployment replaced" in reply.read()
    verify("first")
    host.drain()
    live.stock(host.grant,first,history)
    assert host.activate(policy)
    server = host.running
    verify("first")
    with live.ev.request(server.public,"proxy") as pending:
        server.submitted()
        with server.request(root) as tls:
            tls.sendall(PARTIAL)
            host.drain()
            closed(tls)
        closed(pending)
    live.stock(host.grant,first,history)
    print("PASS private authorization, TLS and DNS rejection, pending rollback, restart, revocation, no replay",flush=True)



def simultaneous(server,*requests):
    # Both requests are written up to the last body byte before either
    # can finish. DD's existing event loop serializes completed commands.
    gate = Barrier(len(requests),timeout=8)
    def publish(pair):
        path,command = pair
        data = json.dumps(command).encode()
        with closing(http.client.HTTPConnection("127.0.0.1",server.private,timeout=10)) as conn:
            conn.request("POST",path,data[:-1],{"Content-Length":str(len(data)),
                         "Authorization":"Bearer "+server.token,"Content-Type":"application/json"})
            gate.wait()
            conn.send(data[-1:])
            with conn.getresponse() as resp:
                body = resp.read()
                assert resp.status == 200,(path,resp.status,body[:120])
                return json.loads(body)["deployment_id"]
    with ThreadPoolExecutor(len(requests)) as pool:
        return list(pool.map(publish,requests))


def stock_workers(grant,active,history):
    # As in L59, reopen a stopped copy without the shared index.
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("control.db","control.db-wal"):
            if (grant/name).exists():
                shutil.copyfile(grant/name,Path(tmp)/name)
        with closing(sqlite3.connect(Path(tmp)/"control.db")) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert sorted(db.execute("SELECT worker_name,deployment_id FROM active_deployments")) == sorted(active.items())
            rows = db.execute("SELECT deployment_id,worker_name,source,config_json FROM deployments")
            actual = sorted(rows)
            expected = sorted((i,d["name"],d["source"],json.dumps(d["config"],separators=(",",":")))
                              for i,d in history.items())
            assert actual == expected


def retained(name,v):
    # The pinned control provider writes one leaf. Four real deployments
    # must fit alongside DD's metadata. Keep D39's larger handler separate.
    command = deployment(name+"-"+v,name)
    command["source"] = "const V="+json.dumps(name+"-"+v)+";\n"+(HERE/"retained.mjs").read_text()
    return command


def retained_reference(command):
    code = """import assert from "node:assert/strict";
    assert.equal(process.version,"v24.22.3");
    assert.equal(process.versions.openssl,"3.5.9");
    const {default:w} = await import("data:text/javascript;base64,"+process.argv[1]);
    globalThis.fetch = async () => new Response("zipped");
    for (const p of ["read","init","read","proxy"])
      console.log(await (await w.fetch(new Request("https://worker.test/"+p))).text());
    """
    data = base64.b64encode(command["source"].encode()).decode()
    lines = subprocess.check_output(["node","--input-type=module","-e",code,data],timeout=10).splitlines()
    empty,imported,mac,proxy = map(json.loads,lines)
    assert empty == "empty" and imported == "imported" and len(mac) == 32
    assert proxy[1] == 200 and len(proxy[2]) == 32
    return mac,proxy


def multi(writer,binary,root,stack):
    certificates(root)
    pem = (root/"ca.pem").read_bytes()
    versions = {name: [retained(name,v) for v in ("one","two")] for name in ("alpha","beta")}
    a1,a2 = versions["alpha"]
    b1,b2 = versions["beta"]
    oracle = {name+"-"+v:retained_reference(retained(name,v)) for name in versions for v in ("one","two")}
    assert len(set(bytes(mac) for mac,_ in oracle.values())) == 4
    large = deployment("alpha-large","alpha")
    large["source"] += "\n//"+"x"*1024
    first = signed(*issuer(root,"first.key"),pem,10,
                   [row(7,"alpha",[release(a1),release(a2),release(large)]),row(8,"beta",[release(b1),release(b2)])])
    signer = issuer(root,"rotated.key")
    restricted = signed(*signer,pem,11,[row(7,"beta",[release(b2)])])
    rotated = signed(*signer,pem,12,
                     [row(7,"beta",[release(b2)]),row(8,"alpha",[release(a1)])])
    services = provision(stack,root,first)
    def launch(*args,**kw):
        return Server(*args,**kw,budget=8000)
    host = Supervisor(stack,root,writer,binary,services,controller=launch)
    other = replica(stack,root/"peer",writer,binary,services,controller=launch)
    deploy,rollback = "/v1/deploy","/v1/admin/rollback"

    def fresh(name,v):
        version = name+"-"+v
        server.check("version",version,name)
        server.check("read","empty",name)
        server.check("init","imported",name)
        server.check("read",oracle[version][0],name)

    def begin(group,name,policy,count=None,queued=False):
        client = group.enter_context(live.ev.request(server.public,"proxy",host=name+".example.com"))
        instance = server.submitted(policy,count)
        tls = None if queued else group.enter_context(server.request(root))
        return client,tls,instance

    def complete(request,version):
        client,tls,_ = request
        tls.sendall(GZIP)
        with live.ev.response(client) as result:
            assert json.loads(result.read()) == oracle[version][1]

    def cancelled(request):
        client,tls,_ = request
        if tls is not None:
            closed(tls)
        with live.ev.response(client,500) as result:
            assert b"deployment replaced" in result.read()

    assert host.activate(first)
    server = host.running
    old_a,old_b = simultaneous(server,(deploy,a1),(deploy,b1))
    fresh("alpha","one")
    fresh("beta","one")
    server.reject(deploy,dict(a1,name="beta"),400)
    server.reject(deploy,large,503)
    server.check("read",oracle["alpha-one"][0],"alpha")
    server.reject(rollback,dict(worker="beta",deployment_id=old_a),404)
    server.check("read",oracle["beta-one"][0],"beta")
    print("PASS concurrent authenticated JS deployments and cross-worker denial",flush=True)

    with ExitStack() as pending:
        keep = [begin(pending,"beta",8,n) for n in range(1,5)]
        queued = begin(pending,"alpha",7,5,queued=True)
        assert len({x[2] for x in keep}) == 1 and keep[0][2] != queued[2]
        server.quiet()
        new_a = server.post(deploy,a2)
        cancelled(queued)
        for request in keep:
            complete(request,"beta-one")
        server.quiet()
    fresh("alpha","two")
    server.check("read",oracle["beta-one"][0],"beta")
    print("PASS four retained beta POSTs and one queued alpha retired before DNS",flush=True)
    with ExitStack() as pending:
        alpha = begin(pending,"alpha",7)
        beta = begin(pending,"beta",8)
        assert alpha[2] != queued[2] and beta[2] == keep[0][2]
        for _,peer,_ in (alpha,beta):
            peer.sendall(PARTIAL)
        restored,new_b = simultaneous(server,(rollback,dict(worker="alpha",deployment_id=old_a)),(deploy,b2))
        assert restored == old_a
        cancelled(alpha)
        cancelled(beta)
        server.quiet()
    fresh("alpha","one")
    fresh("beta","two")
    with ExitStack() as pending:
        for name,policy,previous,version in (("alpha",7,alpha,"alpha-one"),("beta",8,beta,"beta-two")):
            current = begin(pending,name,policy)
            assert current[2] not in (previous[2],queued[2])
            complete(current,version)
    host.drain()
    active = {"alpha":old_a,"beta":new_b}
    history = {old_a:a1,old_b:b1,new_a:a2,new_b:b2}
    assert len(history) == 4
    stock_workers(host.grant,active,history)
    print("PASS simultaneous rollback and deploy, two interrupted TLS requests, fresh keys and stock history",flush=True)

    # Overlap two valid commands for the *same* name. Either serial order
    # is legal. Observe the winner on the public listener before stopping
    # and require that very selection on disk and after restart.
    assert host.activate(first)
    server = host.running
    fresh("alpha","one")
    fresh("beta","two")
    with ExitStack() as pending:
        held = begin(pending,"beta",8)
        stale = begin(pending,"alpha",7)
        ids = simultaneous(server,*[(rollback,dict(worker="alpha",deployment_id=i)) for i in (old_a,new_a)])
        assert ids == [old_a,new_a]
        cancelled(stale)
        complete(held,"beta-two")
    winner = json.loads(live.ev.read(server.public,"version",host="alpha.example.com"))
    assert winner in ("alpha-one","alpha-two")
    selected = old_a if winner == "alpha-one" else new_a
    fresh("alpha",winner.split("-")[1])
    server.check("read",oracle["beta-two"][0],"beta")
    host.drain()
    stock_workers(host.grant,dict(active,alpha=selected),history)
    assert host.activate(first)
    server = host.running
    fresh("alpha",winner.split("-")[1])
    if selected != old_a:
        assert server.post(rollback,dict(worker="alpha",deployment_id=old_a)) == old_a
        fresh("alpha","one")
    host.drain()
    print("PASS overlapping same-name rollbacks, unrelated TLS retained, live, SQL and restart agreed",flush=True)

    receipt = host.confirm(first)
    start = time.monotonic()
    assert host.launch(first,receipt,lease=PARTITION_MS)
    server = host.running
    fresh("alpha","one")
    fresh("beta","two")
    with ExitStack() as pending:
        held = [begin(pending,"alpha",7),begin(pending,"beta",8)]
        for _,peer,_ in held:
            peer.sendall(PARTIAL)
        server.pids = live.children(server.proc)
        assert services.policy.command(b"B") == b"Y"
        services.approve(restricted)
        assert not other.activate(restricted)
        assert host.guard.poll() is None
        joined(host,start,"persistent partition",PARTITION_MS)
        for client,peer,_ in held:
            closed(peer)
            closed(client)
        assert not other.activate(restricted)
        host.drain()
    assert not host.launch(first,receipt)
    assert not host.activate(first)
    assert host.activate(restricted)
    server = host.running
    # The database still names alpha, but the new authority has no row for
    # it. Restoration must decline that worker without disabling beta.
    live.ev.read(server.public,"version",404,host="alpha.example.com")
    server.reject(deploy,a1,400)
    fresh("beta","two")
    with ExitStack() as pending:
        complete(begin(pending,"beta",7),"beta-two")
    host.drain()
    stock_workers(host.grant,active,history)
    print("PASS no restore for withdrawn worker, beta remained available, storage intact",flush=True)
    services.approve(rotated)
    assert host.activate(rotated)
    server = host.running
    fresh("alpha","one")
    fresh("beta","two")
    server.reject(rollback,dict(worker="beta",deployment_id=old_b),500)
    server.reject(deploy,a2,400)
    for name,policy,version in (("alpha",8,"alpha-one"),("beta",7,"beta-two")):
        server.check("read",oracle[version][0],name)
        with ExitStack() as pending:
            complete(begin(pending,name,policy),version)
    print("PASS rotated signer, swapped policies, superseded releases rejected, current keys intact",flush=True)
    with ExitStack() as pending:
        held = [begin(pending,name,policy,n) for n,(name,policy) in
                enumerate([("alpha",8),("beta",7)]*2,1)]
        fifth = begin(pending,"alpha",8,5,queued=True)
        server.pids = live.children(server.proc)
        start = time.monotonic()
        assert services.policy.command(b"V") == b"Y"
        joined(host,start,"persistent explicit revocation")
        closed(fifth[0])
        for client,peer,_ in held:
            closed(peer)
            closed(client)
        host.drain()
    assert not host.activate(rotated)
    stock_workers(host.grant,active,history)
    print("PASS revoked signer denied, joined all persistent workers, no replay or stale delivery",flush=True)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 4:
        raise SystemExit("requires profile, persistent server, pinned Linux integration")
    sys.path.insert(0,sys.argv[3])
    import live_registered as live
    writer = build(sys.argv[1],"admission")
    for test in (run,multi):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            test(writer,Path(sys.argv[2]).resolve(),Path(tmp),stack)
