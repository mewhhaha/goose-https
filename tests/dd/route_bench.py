"""Common public traffic only. The stock server has no D11 relay endpoint."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import math
import statistics
import tempfile
from pathlib import Path
from time import perf_counter_ns
import zlib


def sample(ev, port, encoding):
    start = perf_counter_ns()
    with ev.request(port, "bulk", encoding, ev.BLOCK) as sock, ev.response(sock) as response:
        assert response.chunked and response.getheader("Content-Encoding", "identity") == encoding
        data = response.read()
        elapsed = perf_counter_ns() - start
    plain = data if encoding == "identity" else zlib.decompress(data, 31)
    assert plain == ev.BLOCK * 8
    return elapsed/1e6, len(data)


def compare(ev, server, binary, src, count):
    from test_handoff import stock
    source = ev.javascript(src.parent).replace(b"fallback", b"first-version")
    print("guest sha256", hashlib.sha256(source).hexdigest(),
          "input sha256", hashlib.sha256(ev.BLOCK).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory() as tmp, stock(binary.resolve(), Path(tmp)) as (pub, _, post):
        post("/v1/deploy", dict(name="fixture", source=source.decode(), assets=[], server_modules=[],
                                config=dict(runtime="scriptw", public=True, bindings=[]), temporary=False))
        ports = [("stock", pub), ("restored", server.port)]
        for _, port in ports:
            assert ev.read(port, "ok") == b"first-version"
        for clients in (1, 2):
            with ThreadPoolExecutor(clients) as pool:
                for mode in ("identity", "gzip"):
                    observations = {key: [] for key, _ in ports}
                    for turn in range(count+2):
                        for key, port in ports[::(-1 if turn % 2 else 1)]:
                            pending = [pool.submit(sample, ev, port, mode) for _ in range(clients)]
                            values = [future.result() for future in pending]
                            if turn >= 2:
                                observations[key].extend(values)
                    for key, rows in observations.items():
                        times = sorted(v[0] for v in rows)
                        sizes = {v[1] for v in rows}
                        assert len(rows) == count*clients and len(sizes) == 1
                        print(key, mode, f"clients={clients} n={len(rows)} encoded={sizes.pop()}",
                              f"median={statistics.median(times):.3f}ms",
                              f"p95={times[math.ceil(.95*len(rows))-1]:.3f}ms", flush=True)
