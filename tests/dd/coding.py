"""Independent content coding fixtures through the DD worker boundary."""
import base64
import gzip
import random
import zlib

from reference import URL, oracle
import stock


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
    modern = [(b"br", stock.brotli), (b"zstd", stock.zstd)]
    for name, encoded in [(b"GZip", wire), (b"deflate", z)] + [
            (n, encode(data)) for n, encode in modern]:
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
    for unsupported in [b"unknown", b"gzip, gzip", b"gzip\r\nContent-Encoding: identity", b"deflate"]:
        assert coded(fixed(small, unsupported)) == error
    assert coded(fixed(zlib.compress(b"raw", wbits=-15), b"deflate")) == error
    assert coded(fixed(small), roots="unrelated", reject=True)["error"].startswith("TLS")
    representation = b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 14\r\n\r\n"
    assert coded(representation) == expected_worker(oracle(directory, representation))
    assert coded(chunks(corrupt(z, -1), b"deflate")) == error
    for stall, message in [("cancel", "cancelled"), ("timeout", "timeout")]:
        assert coded(fixed(wire)[:-100], stall=stall) == {"error": message}
    print("ok DD gzip/deflate bounds, checksums, ambiguous codings, cancellation and timeout")

    for name, encode in modern:
        assert coded(fixed(encode(b""), name)) == empty
        for excess in [b"Content-Length: 8388609\r\n\r\n",
                       b"Transfer-Encoding: chunked\r\n\r\n800001\r\n"]:
            head = b"HTTP/1.1 200 OK\r\nContent-Encoding: " + name + b"\r\n"
            assert coded(head + excess) == {"error": "invalid or unsupported exchange"}
        frame = encode(b"one member")
        for bad in (frame[:-1], frame + b"!", frame + frame):
            assert coded(chunks(bad, name)) == error
        # No declared Zstd output size. Exercise the running output budget.
        compress = encode if name == b"br" else lambda b: stock.zstd(b, size=False)
        exact = coded(chunks(compress(bytes(limit)), name))
        assert base64.b64decode(exact["body_b64"]) == bytes(limit)
        assert coded(chunks(compress(bytes(limit + 1)), name)) == error
        for stall, message in [("cancel", "cancelled"), ("timeout", "timeout")]:
            # Complete compressed stream with no HTTP terminator. Even a
            # successful decoder cannot publish a provisional DD response.
            incomplete = chunks(encode(data), name)[:-5]
            assert coded(incomplete, stall=stall) == {"error": message}
        print("ok DD empty, trailing, truncated, exact and excessive, cancel and timeout", name)
    for bad in (corrupt(stock.zstd(data), -1), b"\x28\xb5\x2f\xfd\x01\x00",
                b"\x28\xb5\x2f\xfd\x00\x70"):
        assert coded(fixed(bad, b"zstd")) == error

    # The host knows before dispatch whether it needs stacked decoding.
    # A surprise stack on the candidate path cannot trigger a second POST.
    stacked = chunks(stock.brotli(small), b"gzip, br")
    assert coded(stacked) == error
    assert oracle(directory, stacked).body == b"payload"
    rollback = worker(binary, directory, stacked, mode="decode")
    assert rollback == dict(status=200, url=URL, body_b64="cGF5bG9hZA==",
                            headers=[["Transfer-Encoding", "chunked"], ["X-Body", "yes"]]), rollback
    print("ok DD stack requires preselected rollback, no replay")
