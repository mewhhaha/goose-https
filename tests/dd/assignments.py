"""Independent DDCAv02 encoder and malformed signed admission cases."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile
import time

from managed import RULE, issuer, openssl, sign
from native import build
from reference import certificates
from restart import Policy, Supervisor, provision


def release(worker):
    source = worker["source"].encode()
    config = json.dumps(worker["config"],separators=(",",":"),ensure_ascii=False).encode()
    return sha256(b"DDJSv01\n"+sha256(source).digest()+sha256(config).digest()).digest()


def row(realm,name,versions,rules=RULE):
    name = name.encode()
    return (struct.pack("<qq",realm,len(rules))+rules+bytes([len(name)])+name+
            bytes([len(versions)])+b"".join(versions))


def signed(key,public,pem,epoch,rows):
    now = int(time.time())
    message = b"DDCAv02\n"+struct.pack("<4q",epoch,now-30,now+600,len(rows))+b"".join(rows)+pem
    der = openssl("dgst","-sha256","-sign",key,data=message)
    return Policy(epoch,public,bytes([len(der)])+der+message)


def cases(writer,root,stack):
    certificates(root)
    key,public = issuer(root,"policy.key")
    pem = (root/"ca.pem").read_bytes()
    old = Policy(10,public,sign(key,pem,10,table=[(7,RULE)]))
    services = provision(stack,root,old)
    host = Supervisor(stack,root,writer,None,services)
    assert host.confirm(old)
    one,two = sha256(b"one").digest(),sha256(b"two").digest()
    a = row(7,"alpha",[one])
    bad = [[a,row(8,"alpha",[two])],[a,row(7,"beta",[two])],
           [a,row(8,"beta",[])],[a,row(8,"beta",[one,one])],
           [a,row(8,"beta",[sha256(bytes([i])).digest() for i in range(9)])],
           [a,row(8,"beta",[two],b"*.test:8443\n")],[row(8,"beta",[two])],
           [a,row(8,"beta",[two],b"Example.test:8443\n")],
           [a,row(8,"beta",[two],b"dup.test:8443\ndup.test:8443\n")],
           [a,row(8,"beta",[two])[:-1]]]
    bad += [[a,row(8,name,[two])] for name in ("","BETA","-beta","beta-","be.ta","b\0eta","a"*64)]
    before = services.head()
    for epoch,rows in enumerate(bad,11):
        invalid = signed(key,public,pem,epoch,rows)
        services.approve(invalid)
        assert not host.confirm(invalid),epoch
        assert before == services.head() == (host.state/"current").read_bytes()
    valid = signed(key,public,pem,50,[a,row(8,"b"*63,[sha256(bytes([i])).digest() for i in range(8)])])
    services.approve(valid)
    assert not host.confirm(valid,candidate=valid.blob[:-1]+b"X")
    assert not host.confirm(valid,policy="offline")
    assert not host.confirm(valid,clock="zero")
    assert before == services.head() == (host.state/"current").read_bytes()
    assert host.confirm(valid) and not host.confirm(old)
    print("DDCAv02 admission verified,",len(bad),"signed malformed tables rejected, bad pin, missing authority, bad clock and stale generation denied")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile",choices=("fast","release"),required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        cases(build(args.profile,"admission"),Path(directory),stack)
