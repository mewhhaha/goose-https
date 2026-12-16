"""Cold builds and full-process local timings. All peers run on this host."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import math
from pathlib import Path
import platform
import ssl
import statistics
import subprocess
import sys
import tempfile
from time import perf_counter

from compare import expected_worker, worker
from reference import FIXED, build_reference, oracle
from stage import ROOT, stage_worker
from test import certificates, compile_test


def measure(label, operation, count, concurrency):
    def sample(_):
        begin = perf_counter()
        operation()
        return (perf_counter() - begin) * 1000

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        start = perf_counter()
        elapsed = sorted(pool.map(sample, range(count)))
        duration = perf_counter() - start
    print(f"{label} n={count} workers={concurrency} "
          f"median={statistics.median(elapsed):.2f}ms "
          f"p95={elapsed[math.ceil(0.95 * count) - 1]:.2f}ms "
          f"rate={count / duration:.1f}/s")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    options = parser.parse_args()
    if not __debug__ or options.count < 1:
        raise SystemExit("Benchmarks require assertions and positive --count")
    print(platform.platform(), platform.python_version(), ssl.OPENSSL_VERSION, flush=True)
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT / "scripts/prepare.py"], check=True)
    build_reference()
    stage_worker()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        data = bytes(range(256)) * 256
        large = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n" + data
        for profile in ["fast", "release"]:
            binary, = compile_test("worker", "aot", profile, ROOT / "tests/dd")
            for label, response, concurrency in [
                ("3B", FIXED, 1), ("64KiB", large, 1), ("64KiB", large, 4)
            ]:
                expected = expected_worker(oracle(directory, response))

                if profile == "release":
                    def baseline():
                        assert expected_worker(oracle(directory, response)) == expected

                    measure(f"libcurl {label}", baseline, options.count, concurrency)

                def transaction():
                    actual = worker(binary, directory, response)
                    assert actual == expected

                measure(f"AOT {profile} {label}", transaction, options.count, concurrency)


if __name__ == "__main__":
    main()
