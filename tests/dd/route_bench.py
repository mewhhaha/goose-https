"""Common public traffic only. The stock server has no D11 relay endpoint."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import math
import statistics
import tempfile
from pathlib import Path
from time import perf_counter_ns
import zlib

from bench import process_cpu
from wire import public_gzip


def sample(ev, port, encoding, expected):
    start = perf_counter_ns()
    with ev.request(port, "bulk", encoding, ev.BLOCK) as sock, ev.response(sock) as response:
        assert response.chunked and response.getheader("Content-Encoding", "identity") == encoding
        data = response.read()
        elapsed = perf_counter_ns() - start
    assert data == expected
    plain = data if encoding == "identity" else zlib.decompress(data, 31)
    assert plain == ev.BLOCK * 8
    return elapsed/1e6, len(data), hashlib.sha256(data).hexdigest()


def stock_runner(ev, native, timeout_ms):
    # Adjust only the environment of the *timed* stock process. The
    # separate control-backup generator keeps the handoff's exact defaults.
    import sys
    from event_loop import replace
    from server_build import BUILD
    assert "test_handoff" not in sys.modules
    helper = ev.dd.ROOT / "integration/test_handoff.py"
    assert helper.resolve().is_relative_to(BUILD.resolve())
    mode = "required" if native else "0"
    settings = dict(DD_SCRIPTW_NATIVE=mode, DD_SCRIPTW_IDLE_MS="0", DD_SCRIPTW_MEMO="0",
                    DD_SCRIPTW_THREADS="1", DD_SCRIPTW_TIMEOUT_MS=str(timeout_ms))
    text = replace(helper.read_text(), '"DD_SCRIPTW_NATIVE": "0"', "**"+repr(settings))
    if native:
        text = replace(text, "38ab9ebcaff9c8696d4026b0a59167ed4518f2dcd498faa689808e5cb3a86179",
                       "66bd5d60e745894054f29821fa8703803c3e8af39f1d7f07f248a19c0edfb619")
    text = replace(text, 'yield public, data / "control.db",', 'yield public, p.pid,')
    helper.write_text(text)
    from test_handoff import stock
    print("timed stock DD", settings, flush=True)
    return stock


def compare(ev, server, binary, src, count, *, native):
    stock = stock_runner(ev, native, server.budget)
    source = ev.javascript(src.parent).replace(b"fallback", b"first-version")
    print("guest sha256", hashlib.sha256(source).hexdigest(),
          "input sha256", hashlib.sha256(ev.BLOCK).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory() as tmp, stock(binary.resolve(), Path(tmp)) as (pub, stock_pid, post):
        post("/v1/deploy", dict(name="fixture", source=source.decode(), assets=[], server_modules=[],
                                config=dict(runtime="scriptw", public=True, bindings=[]), temporary=False))
        ports = [("stock", pub), ("restored", server.port)]
        processes = {"stock": [stock_pid],
                     "restored": [server.proc.pid, *(p.name for p in server.workers)]}

        def cpu(arm):
            return sum(process_cpu(pid) for pid in processes[arm])

        for _, port in ports:
            assert ev.read(port, "ok") == b"first-version"
        for clients in (1, 2):
            with ThreadPoolExecutor(clients) as pool:
                for mode in ("identity", "gzip"):
                    expected = {key: (ev.BLOCK * 8 if mode == "identity" else
                                      public_gzip(ev.BLOCK, stock=key == "stock")) for key, _ in ports}
                    observations = {key: [] for key, _ in ports}
                    costs = {key: [] for key, _ in ports}
                    for turn in range(count+2):
                        for key, port in ports[::(-1 if turn % 2 else 1)]:
                            begin = cpu(key)
                            pending = [pool.submit(sample, ev, port, mode, expected[key]) for _ in range(clients)]
                            values = [future.result() for future in pending]
                            if turn >= 2:
                                costs[key].append((cpu(key)-begin)/clients/1e6)
                                observations[key].extend(values)
                    assert len({n for rows in observations.values() for _, n, _ in rows}) == 1
                    for key, rows in observations.items():
                        times = sorted(v[0] for v in rows)
                        sizes = {v[1] for v in rows}
                        hashes = {v[2] for v in rows}
                        assert len(rows) == count*clients and len(sizes) == len(hashes) == 1
                        print(key, mode, f"clients={clients} n={len(rows)} encoded={sizes.pop()}",
                              f"sha256={hashes.pop()} cpu_ms={statistics.median(costs[key]):.3f}",
                              f"median={statistics.median(times):.3f}ms",
                              f"p95={times[math.ceil(.95*len(rows))-1]:.3f}ms", flush=True)
