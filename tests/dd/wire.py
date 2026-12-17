"""C34 records from the restored DD producer through a verified loopback peer."""
import base64
from hashlib import sha256
import io
import json
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import zlib

import peer
from compare import worker

MANIFEST = "f9e9906c1029b1414eea2eaf90296f533bd44f9e4917bddac6c76ac7b26dce31"
LIMIT = 320 * 1024


def records():
    data = Path(__file__).with_name("c34.json").read_bytes()
    assert sha256(data).hexdigest() == MANIFEST
    manifest = json.loads(data)
    assert manifest["version"] == 1
    pending = {(route, mode) for route in ("stream", "bulk", "broken")
               for mode in ("identity", "gzip", "deflate", "br", "zstd")}
    for item in manifest["records"]:
        route, mode = item["route"], item["coding"]
        pending.remove((route, mode))
        assert item["file"] == f"{route}.{mode}.http"
        assert item["complete"] == (route != "broken")
        yield item
    assert not pending


def public_gzip(block, *, stock):
    # DD encoding.c uses gzip level 2, default strategy and a sync flush
    # per 32 KiB part. Require the actual native DD digest before deriving
    # the independent C34 representation. Only RFC 1952 OS byte 9 differs.
    z = zlib.compressobj(2, zlib.DEFLATED, 31)
    wire = b"".join(z.compress(block) + z.flush(zlib.Z_SYNC_FLUSH) for _ in range(8))
    wire += z.flush()
    assert sha256(wire).hexdigest() == "6d3674ebbbe497907d5e5e0866c58e0dd648154a3a802adf46a67134d3a7cf3a"
    assert wire[9] == 3
    return wire if stock else wire[:9] + b"\xff" + wire[10:]


def capture(ev, port):
    # Use the independent producer's digests, never bless the current output.
    result = {}
    for item in records():
        body = ev.BLOCK if item["route"] == "bulk" else b""
        with ev.request(port, item["route"], item["coding"], body) as sock, sock.makefile("rb") as f:
            wire = f.read(LIMIT + 1)
        assert 0 < len(wire) <= LIMIT
        assert sha256(wire).hexdigest() == item["wire_sha256"], item["file"]
        if item["file"] == "bulk.gzip.http":
            with ev.response(SimpleNamespace(makefile=lambda mode: io.BytesIO(wire))) as reply:
                assert reply.chunked and reply.read() == public_gzip(ev.BLOCK, stock=False)
        result[item["file"]] = wire
    print("ok 15 restored DD responses equal the independent C34 wire digests", flush=True)
    return result


def receive(binary, directory, sources):
    for item in records():
        wire = sources[item["file"]]
        assert sha256(wire).hexdigest() == item["wire_sha256"]
        if item["complete"]:
            actual = worker(binary, directory, wire, mode="goose-coded")
            assert actual["status"] == 200
            assert actual == worker(binary, directory, wire, mode="decode"), item["file"]
            body = base64.b64decode(actual["body_b64"], validate=True)
            assert sha256(body).hexdigest() == item["decoded_sha256"]
            assert all(k.lower() not in ("content-encoding", "content-length") for k, v in actual["headers"])
            if item["route"] == "stream":
                assert ["x-stream", "yes"] in actual["headers"]
        else:
            with patch.object(peer, "PARTIAL", wire):
                actual = worker(binary, directory, wire, mode="goose-coded")
            assert actual == {"error": "incomplete response"}, actual
    print("ok C34 verified TLS, 10 complete responses match libcurl and 5 truncations rejected")
