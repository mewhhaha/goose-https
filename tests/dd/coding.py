"""Independent gzip and RFC 1950 fixtures through the DD worker boundary."""
import base64
import gzip
import random
import zlib

from reference import URL, oracle


def fixed(wire, coding=b"gzip"):
    return (b"HTTP/1.1 200 OK\r\nContent-Encoding: " + coding +
            b"\r\nX-Body: yes\r\nContent-Length: %d\r\n\r\n" % len(wire)) + wire


def chunks(wire, coding):
    return (b"HTTP/1.1 200 OK\r\nContent-Encoding: " + coding +
            b"\r\nTransfer-Encoding: chunked\r\nX-Body: yes\r\n\r\n" +
            b"".join(b"%x\r\n" % len(chunk) + chunk + b"\r\n"
                     for i in range(0, len(wire), 1281)
                     for chunk in [wire[i:i+1281]]) + b"0\r\n\r\n")


def corrupt(wire, index):
    damaged = bytearray(wire)
    damaged[index] ^= 1
    return bytes(damaged)


def check(binary, directory, worker, expected_worker):
    def coded(response, **kw):
        return worker(binary, directory, response, mode="goose-coded", **kw)

    data = random.Random(19).randbytes(78000) + b"ab" * 90000
    wire = gzip.compress(data, mtime=0)
    z = zlib.compress(data)
    for name, encoded in [(b"GZip", wire), (b"deflate", z)]:
        assert len(encoded) > 4 * 16384
        for frame in (fixed, chunks):
            response = frame(encoded, name)
            ref = expected_worker(oracle(directory, response))
            ref["headers"] = [h for h in ref["headers"]
                              if h[0].lower() not in ("content-encoding", "content-length")]
            assert base64.b64decode(ref["body_b64"]) == data
            assert ["X-Body", "yes"] in ref["headers"]
            assert coded(response) == ref
            assert worker(binary, directory, response, mode="decode") == ref
            print("ok DD decoded parity", name.decode(), frame.__name__)
    empty = coded(fixed(gzip.compress(b"", mtime=0)))
    assert empty == dict(status=200, url=URL, headers=[["X-Body", "yes"]], body_b64="")
    limit = 8388608
    exact = coded(fixed(gzip.compress(bytes(limit), mtime=0)))
    assert base64.b64decode(exact["body_b64"]) == bytes(limit)
    error = {"error": "invalid or excessive content encoding"}
    small = gzip.compress(b"payload", mtime=0)
    for invalid in [wire[:-1], wire + b"!", small + small, corrupt(wire, -1),
                    corrupt(wire, -8), gzip.compress(bytes(limit + 1), mtime=0)]:
        assert coded(fixed(invalid)) == error
    for unsupported in [b"br", b"gzip, gzip", b"gzip\r\nContent-Encoding: identity", b"deflate"]:
        assert coded(fixed(small, unsupported)) == error
    assert coded(fixed(zlib.compress(b"raw", wbits=-15), b"deflate")) == error
    assert coded(fixed(small), roots="unrelated", reject=True)["error"].startswith("TLS")
    representation = b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 14\r\n\r\n"
    assert coded(representation) == expected_worker(oracle(directory, representation))
    assert coded(chunks(corrupt(z, -1), b"deflate")) == error
    for stall, message in [("cancel", "cancelled"), ("timeout", "timeout")]:
        assert coded(fixed(wire)[:-100], stall=stall) == {"error": message}
    print("ok DD gzip/deflate bounds, checksums, ambiguous codings, cancellation and timeout")
