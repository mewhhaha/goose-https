"""Exercise the pinned DD wrapper and typed Goose provider in both profiles."""
import argparse
from hashlib import pbkdf2_hmac, sha256
import json
import os
import struct
import subprocess
from pathlib import Path
import shutil
import tempfile

import register_evp
from server_build import BUILD, VENDOR, compile_server, outbound, packages

HERE = Path(__file__).parent


def build(profile):
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        _, _, event = packages(work)
        src = event.dd.unpack_dd(work)/"src"
        (src/"linux").symlink_to(VENDOR/"goose-linux/linux")
        outbound(src)
        register_evp.install(src)
        entry = src/"evp_probe.goose"
        shutil.copyfile(HERE/entry.name,entry)
        return compile_server(profile,entry,"evp")


def word(n):
    return struct.pack("<I",n)


def field(data):
    return word(len(data))+data


def vectors():
    raw = (HERE/"evp_vectors.json").read_bytes()
    assert sha256(raw).hexdigest() == "e00272eb5c665f6d0066a3f1c83f4a9bdd1ab0181a77cf5bfa27323dfe99cca3"
    rows = json.loads(raw)
    assert len(rows) == 38
    # Published answers independent of the generator. DD's stock oracle
    # runs these same FIPS / RFC / NIST examples in a separate process.
    answers = dict((name,result) for name,_,_,result in rows)
    for label,expected in {
        "SHA-256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "HMAC SHA-256 20":"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        "PBKDF2 SHA-1 20":"ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        "HKDF SHA-256 42":"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        "GCM 16 16 seal":"0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
        "GCM 32 16 seal":"cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
    }.items():
        assert answers[label] == expected
    return [(name,op,bytes.fromhex(data),bytes.fromhex(result),0) for name,op,data,result in rows]


def check(binary, cases, *, cancelled=False):
    frames = b"".join(struct.pack("<BBI",op,mode,len(data))+data for _,op,data,_,mode in cases)
    fd = os.eventfd(int(cancelled),os.EFD_NONBLOCK)
    try:
        p = subprocess.run([binary,"--",str(fd)],pass_fds=(fd,),input=frames,capture_output=True,
                           timeout=20,check=True)
    finally:
        os.close(fd)
    assert not p.stderr, p.stderr[:200]
    pos = 0
    for label,_,_,expected,_ in cases:
        ok,size = struct.unpack_from("<BI",p.stdout,pos)
        pos += 5
        assert (ok,size) == (int(expected is not None),len(expected or b"")), (label,ok,size)
        assert p.stdout[pos:pos+size] == (expected or b""),label
        pos += size
    assert len(p.stdout) == pos


def cases(binary):
    good = vectors()
    check(binary,good)
    print("ok 38 stock WebCrypto cases and published answers",flush=True)
    bad = []
    def deny(label,op,data,mode=0):
        bad.append((label,op,data,None,mode))
    tags = []
    for label,op,data,result,_ in good:
        if op in (6,7):
            # The pinned stock frames have full tags. Only the tag suffix
            # changes with the requested length. Keep the same AAD and IV.
            for n in (4,8,12,13,14,15,16):
                name = f"{label} tag={n}"
                frame = word(n)+data[4:]
                if op == 6:
                    tags.append((name,op,frame,result[:len(result)-16+n],0))
                    continue
                frame = frame[:len(frame)-16+n]
                tags.append((name,op,frame,result,0))
                deny(name+" short",op,frame[:-1])
                for i in range(n):
                    changed = bytearray(frame)
                    changed[-1-i] ^= 1
                    deny(name+f" changed tag byte {i}",op,bytes(changed))
                if result:
                    changed = bytearray(frame)
                    changed[-1-n] ^= 1
                    deny(name+" changed ciphertext",op,bytes(changed))
            for n in (0,1,2,3,5,6,7,9,10,11,17):
                deny(label+" invalid tag size",op,word(n)+data[4:])
        if op >= 5:
            deny(label+" truncated frame",op,data[:7])
            deny(label+" invalid prefix",op,word(0xffffffff)+data[4:])
        deny(label+" expired",op,data,1)
    check(binary,tags)
    print("ok",len(tags),"AES-GCM seal/open cases across seven tag sizes",flush=True)
    for op in (0,10,255):
        deny("unknown",op,b"")
    deny("slice past end",5,word(2)+word(0xffffffff))
    deny("bad IV",6,word(16)+field(bytes(16))+field(bytes(11))+field(b""))
    deny("AES-192",6,word(16)+field(bytes(24))+field(bytes(12))+field(b""))
    deny("oversize",2,bytes(65537))
    for rounds,size,salt in [(0,32,0),(0xffffffff,32,0),(16385,1,0),(8193,33,0),
                              (1,0,0),(1,16321,0),(1,0xffffffff,0),(1,4096,2049)]:
        deny("PBKDF2 bound",8,word(2)+word(rounds)+word(size)+field(b"k")+bytes(salt))
    for alg,size,info in [(1,32,0),(2,0,0),(2,8161,0),(4,16321,0),(2,32,1025)]:
        deny("HKDF bound",9,word(alg)+word(size)+field(b"k")+field(b"")+bytes(info))
    exact = word(2)+word(16384)+word(32)+field(b"k")+b"s"
    deny("expired during bounded call",8,exact,2)
    # Reuse the caller's result across failures and new operations.
    check(binary, [*good,*bad,*good,
                   ("frame cap",2,bytes(65536),sha256(bytes(65536)).digest(),0),
                   ("PBKDF2 cap",8,exact,pbkdf2_hmac("sha256",b"k",b"s",16384),0)])
    check(binary,[(name,op,data,None,0) for name,op,data,_,_ in good],cancelled=True)
    print("ok",len(bad),"invalid or expired requests, 38 cancelled, inclusive caps and recovery",flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile",choices=("fast","release"),required=True)
    cases(build(parser.parse_args().profile))
