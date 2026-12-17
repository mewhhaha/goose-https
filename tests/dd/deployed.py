"""D39. Real DD listeners, private deploy and rollback, public JS and managed TLS."""
import base64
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
        assert self.proc.stdin.write(struct.pack("<q",epoch)+sha256(blob).digest()) == 40
        assert select.select([self.proc.stderr],[],[],15)[0]
        banner = self.proc.stderr.readline()
        assert banner.startswith(b"dd_server (Goose): public=http://127.0.0.1:"),banner
        for port in (self.public,self.private):
            assert live.ev.read(port,"healthz") == b'{"ok":true}'

    def stop(self):
        assert self.proc.wait(timeout=8) == 0
        assert live.ev.drain_group(self.proc) == 0
        assert not self.proc.stdout.read() and not self.proc.stderr.read()
        self.quiet()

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

    def check(self,path,expected):
        value = json.loads(live.ev.read(self.public,path))
        assert value == expected,(path,value,expected)
        self.quiet()

    def proxy(self,root,success,cert="leaf",address="127.0.0.1"):
        with live.ev.request(self.public,"proxy") as client:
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


def deployment(version):
    source = (HERE/"deployed.mjs").read_text()
    return dict(name="fixture",source="const VERSION = "+json.dumps(version)+";\n"+source,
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
        with server.request(root) as tls:
            tls.sendall(PARTIAL)
            host.drain()
            closed(tls)
        closed(pending)
    live.stock(host.grant,first,history)
    print("PASS private authorization, TLS and DNS rejection, pending rollback, restart, revocation, no replay",flush=True)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 4:
        raise SystemExit("requires profile, persistent server, pinned Linux integration")
    sys.path.insert(0,sys.argv[3])
    import live_registered as live
    writer = build(sys.argv[1],"admission")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        run(writer,Path(sys.argv[2]).resolve(),root,stack)
