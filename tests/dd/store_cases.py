"""Run the persistent DD gate and interrupt actual deployment publication."""
from contextlib import ExitStack, closing
import http.client
import json
import os
from pathlib import Path
import select
import signal
import sys
import tempfile
import time
from uuid import UUID

import deployed as dd
from assignments import release, row, signed
from broker_recovery import disk
from fencing import joined, replica
from managed import issuer
from native import build
from peer import closed
from reference import certificates, GZIP, PARTIAL
from restart import Supervisor, provision


class CutServer(dd.Server):
    lost = False

    def __init__(self,*args,marker,**kw):
        self.marker = marker
        super().__init__(*args,**kw)

    def crash(self,leader_only):
        # Only this disposable server's new process group. Keep the guard
        # and authority alive until the supervisor proves retirement.
        assert self.proc.poll() is None and os.getpgid(self.proc.pid) == self.proc.pid
        start = time.monotonic()
        if leader_only:
            self.proc.kill()
        else:
            os.killpg(self.proc.pid,signal.SIGKILL)
        assert self.proc.wait(timeout=2) == -signal.SIGKILL
        # L59's subreaper owns cleanup after leader death. Do not infer
        # that every orphan would stop on its own without that supervisor.
        assert dd.live.ev.drain_group(self.proc) >= len(self.pids)
        assert not any(Path("/proc",pid).exists() for pid in self.pids)
        elapsed = time.monotonic()-start
        assert elapsed < 2
        print("PASS DD loss", "leader" if leader_only else "group", "through supervised reap ms",
              round(elapsed*1000,2), "budget 2000",flush=True)
        self.lost = True

    def stop(self):
        if not self.lost:
            return super().stop()
        assert self.proc.returncode == -signal.SIGKILL
        assert not self.buffer and not self.proc.stdout.read() and not self.proc.stderr.read()
        self.quiet()


def overlap(group,server,commands):
    # Both connections carry authenticated POSTs before either can finish.
    # A command that lost its reply has uncertain status. Never resend it.
    clients = {}
    for name,(path,payload) in commands.items():
        data = json.dumps(payload).encode()
        conn = group.enter_context(closing(http.client.HTTPConnection("127.0.0.1",server.private,timeout=5)))
        assert data.endswith(b"}")
        conn.request("POST",path,data[:-1],{"Content-Length":str(len(data)),
                     "Authorization":"Bearer "+server.token,"Content-Type":"application/json"})
        clients[name] = conn
    for conn in clients.values():
        conn.send(b"}")
    return clients


def interruption(writer,binary,root,stack):
    certificates(root)
    pem = (root/"ca.pem").read_bytes()
    names = ("alpha","beta")
    one = {n:dd.retained(n,"one") for n in names}
    two = {n:dd.retained(n,"two") for n in names}
    oracle = {(n,v):dd.retained_reference(table[n]) for n in names
              for v,table in (("one",one),("two",two))}
    original = issuer(root,"original.key")
    rotated = issuer(root,"successor.key")
    def policy(epoch,versions,signer=rotated):
        return signed(*signer,pem,epoch,[row(i,n,[release(source[n]) for source in versions[n]])
                                       for i,n in enumerate(names,7)])
    both = {n:[one,two] for n in names}
    first = policy(10,both,original)
    services = provision(stack,root,first)
    marker = "dd-store-v1"
    starts = []
    def launch(*args,**kw):
        starts.append(marker)
        return CutServer(*args,**kw,marker=marker,budget=8000)
    host = Supervisor(stack,root,writer,binary,services,controller=launch)
    other = replica(stack,root/"other",writer,binary,services,controller=launch)
    deploy,rollback = "/v1/deploy","/v1/admin/rollback"
    def boot(head,cut="store"):
        nonlocal marker
        marker = "dd-"+cut+"-v1"
        assert host.activate(head)
        return host.running

    def deny(head,**kw):
        before = len(starts)
        assert not host.activate(head,**kw)
        assert host.running is None and len(starts) == before

    def verify(s,n,v):
        s.check("version",n+"-"+v,n)
        s.check("read","empty",n)
        s.check("init","imported",n)
        s.check("read",oracle[n,v][0],n)
        with dd.live.ev.request(s.public,"proxy",host=n+".example.com") as client:
            s.submitted(7+names.index(n),1)
            with s.request(root) as tls:
                tls.sendall(GZIP)
            with dd.live.ev.response(client) as response:
                assert json.loads(response.read()) == oracle[n,v][1]
        s.quiet()

    server = boot(first)
    initial = dict(zip(names,dd.simultaneous(server,*[(deploy,one[n]) for n in names]),strict=True))
    active = initial.copy()
    history = {initial[n]:one[n] for n in names}
    host.drain()
    dd.stock_workers(host.grant,active,history)

    def interrupt(head,phase,commands,fault,versions):
        s = boot(head,phase)
        for n in names:
            verify(s,n,versions[n])
        with ExitStack() as pending:
            # Saturate the real transfer pool, then queue a fifth POST.
            # The scheduler barrier below cannot be mistaken for a sleep.
            clients,peers = [],[]
            for count,n in enumerate(names*2+("alpha",),1):
                clients.append(pending.enter_context(dd.live.ev.request(s.public,"proxy",host=n+".example.com")))
                s.submitted(7+names.index(n),count)
                if count <= 4:
                    peer = pending.enter_context(s.request(root))
                    peer.sendall(PARTIAL)
                    peers.append(peer)
            control = overlap(pending,s,commands)
            observed,name,dep = s.line().decode().split()
            assert observed == phase and name in commands and str(UUID(dep)) == dep
            action,payload = commands[name]
            if action == deploy:
                assert dep not in history
            else:
                assert dep == payload["deployment_id"]
            # Public input arriving while DD is held must never dispatch.
            late = pending.enter_context(dd.live.ev.request(s.public,"proxy",host=name+".example.com"))
            s.pids = dd.live.children(s.proc)
            assert s.pids and not select.select([late,*clients,*[c.sock for c in control.values()]],[],[],0)[0]
            s.quiet()
            assert disk(services).owner == host.owner
            if fault == "crash":
                s.crash(leader_only=phase == "prepared")
                assert host.guard.poll() is None and not other.activate(head)
            else:
                start = time.monotonic()
                if fault == "revoke":
                    assert services.policy.command(b"V") == b"Y"
                else:
                    assert fault == "broker"
                    services.policy.proc.kill()
                assert s.line() == b"withheld"
                joined(host,start,"DD "+phase+" "+fault)
            for peer in peers:
                closed(peer)
            for client in [*clients,late]:
                closed(client)
            for n,conn in control.items():
                if fault == "crash" or n != name:
                    closed(conn.sock)
                else:
                    # DD can close before its queued error is flushed.
                    try:
                        with conn.getresponse() as response:
                            assert response.status == 409
                            error = json.loads(response.read())
                            assert error["code"] == "conflict" and error["retryable"] is False
                            expected = ("deployment authority withdrawn before selection" if phase == "prepared"
                                        else "deployment selected but unpublished, reconcile before retry")
                            assert error["error"] == expected
                            print("PASS non-retryable conflict for",phase,flush=True)
                    except (http.client.RemoteDisconnected,ConnectionResetError):
                        pass
            s.quiet()
            if fault == "broker":
                proof = host.retire()
                services.restart(stack,-signal.SIGKILL)
                assert disk(services).owner == proof
            else:
                host.drain()
                proof = None
        if phase == "selected":
            active[name] = dep
            if action == deploy:
                history[dep] = payload
        dd.stock_workers(host.grant,active,history)
        return name,proof

    v1 = dict.fromkeys(names,"one")
    updates = {n:(deploy,two[n]) for n in names}
    interrupt(first,"prepared",updates,"crash",v1)
    assert active == initial and len(history) == 2
    deny(first,policy="offline")
    print("PASS prepared JS lost before SQL, both original rows intact, offline broker zero launches",flush=True)
    changed,_ = interrupt(first,"selected",updates,"crash",v1)
    other_name = next(n for n in names if n != changed)
    assert active[changed] != initial[changed] and active[other_name] == initial[other_name] and len(history) == 3
    selected = active[changed]
    restricted = policy(11,{n:[one] for n in names})
    services.approve(restricted)
    deny(first)
    deny(restricted,policy="offline")
    server = boot(restricted)
    dd.live.ev.read(server.public,"proxy",404,host=changed+".example.com")
    server.quiet()
    verify(server,other_name,"one")
    host.drain()
    dd.stock_workers(host.grant,active,history)
    print("PASS committed selection survived SIGKILL, one concurrent winner, no unauthorized restore or older fallback",flush=True)

    # Reapprove the selected bytes and roll back under the same publication
    # guard. The database can advance even though DD never replied success.
    restored = policy(12,both)
    services.approve(restored)
    versions = dict(v1)
    versions[changed] = "two"
    undo = {changed:(rollback,dict(worker=changed,deployment_id=initial[changed]))}
    interrupt(restored,"selected",undo,"revoke",versions)
    assert active == initial
    deny(restored)
    print("PASS selected rollback withheld after revocation, committed pointer persisted, no revoked restart",flush=True)

    next_head = policy(13,both)
    services.approve(next_head)
    redo = {changed:(rollback,dict(worker=changed,deployment_id=selected))}
    _,proof = interrupt(next_head,"selected",redo,"broker",v1)
    deny(next_head)
    final = policy(14,both)
    services.approve(final)
    deny(final)
    assert services.policy.command(b"D"+proof) == b"Y"
    deny(final,policy="offline")
    server = boot(final)
    for n in names:
        verify(server,n,versions[n])
    host.drain()
    dd.stock_workers(host.grant,active,history)
    print("PASS broker loss at SQL selection, ownership fenced through restart, joined release, authorized recovery without replay",flush=True)

    # Exercise both live withdrawal checks on deployment (not just rollback).
    outstanding = {other_name:updates[other_name]}
    interrupt(final,"prepared",outstanding,"revoke",versions)
    assert len(history) == 3 and active[other_name] == initial[other_name]
    deny(final)
    last = policy(15,both)
    services.approve(last)
    interrupt(last,"selected",outstanding,"revoke",versions)
    assert len(history) == 4 and active[other_name] != initial[other_name]
    deny(last)
    print("PASS deployment revoked on both sides of SQL, only selected row persisted, no reactivation",flush=True)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 4:
        raise SystemExit("requires profile, persistent server, pinned Linux integration")
    sys.path.insert(0,sys.argv[3])
    import live_registered
    dd.live = live_registered
    writer = build(sys.argv[1],"admission")
    for test in (dd.run,dd.multi,interruption):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            test(writer,Path(sys.argv[2]).resolve(),Path(tmp),stack)
