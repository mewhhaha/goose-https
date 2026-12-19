"""Screen direct optimizer settings on the B24 public vectors, outside B17."""
import argparse
from hashlib import sha256
from itertools import permutations
import os
from pathlib import Path
import shutil
from statistics import median
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, "tests/dd")
import provider_cost as kat


def file_hash(file):
    return sha256(file.read_bytes()).hexdigest()


def samples(exe, mode):
    if exe == "stock":
        return kat.stock(mode == 0)
    data = bytes([mode]) + (kat.WIRE if mode == 0 else kat.SIG)
    result = subprocess.check_output([exe], input=data, timeout=60)
    values = struct.unpack("<25Q", result)
    assert min(values) > 0
    return values


def compare(current, trained, mode, label):
    # Both binaries must accept the same public positives and reject the
    # negatives, with erasure, before taking any diagnostic samples.
    arms = {"current": current, label: trained, "stock": "stock"}
    for exe in arms.values():
        samples(exe, mode)
    for n, order in enumerate(permutations(arms), 1):
        for arm in order:
            times = samples(arms[arm], mode)
            warm = sorted(times[1:])
            print("timing", mode, n, arm, f"first_ns={times[0]}",
                  f"n={len(warm)}", f"p50_ns={median(warm):.1f}", f"p95_ns={warm[22]}", flush=True)


def check(profile, work, size):
    fast = profile == "fast"
    source = kat.BUILD/"provider_cost.goose"
    shutil.copyfile(Path(kat.__file__).with_suffix(".goose"), source)
    module = work/"work.wasm"
    subprocess.run([kat.GOOSEW, source, "--wasm-outline", "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "65535", "-O0" if fast else "-O2",
                    "-o", module], check=True)
    flags = ["--baseline"] if fast else []
    def build(label, *extras):
        dest = work/label
        subprocess.run(["wtime-aot", module, "--backend", "x64", "--guard-pages", *flags,
                        *extras, "-o", dest], check=True, timeout=120)
        print("elf", label, file_hash(dest), "bytes", dest.stat().st_size, flush=True)
        return dest

    print("screen", profile, "module", file_hash(module), flush=True)
    current = build("worker")
    expected = (kat.ROOT/"docs/benchmarks/b24"/(profile+".txt")).read_text().splitlines()[0].split()[2]
    assert file_hash(current) == expected
    small = build("small", "--opt-size")
    if size:
        for mode in (0, 1, 2):
            compare(current, small, mode, "small")
        return
    # Use a separate public profile per call path. This tests each compiler
    # knob under favorable conditions. No production input or TLS state.
    for mode in (0, 1, 2):
        data = work/f"public-{mode}.data"
        recorder = build(f"record-{mode}", "--pgo-gen", data)
        samples(recorder, mode)
        assert data.is_file() and 0 < data.stat().st_size <= 64*1024*1024
        print("profile_bytes", mode, data.stat().st_size, flush=True)
        trained = build(f"trained-{mode}", "--pgo-use", data)
        if file_hash(trained) == expected:
            samples(current, mode)
            samples(trained, mode)
            print("identical", mode, flush=True)
        else:
            compare(current, trained, mode, "trained")
    for mode in (0, 1, 2):
        samples(small, mode)
    print("size_identical", file_hash(small) == expected, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["release", "fast"], required=True)
    parser.add_argument("--size", action="store_true")
    options = parser.parse_args()
    if not __debug__ or len(os.sched_getaffinity(0)) != 1:
        parser.error("require assertions and one CPU")
    assert kat.__version__ == "43.0.0" and kat.backend.openssl_version_text() == "OpenSSL 3.5.7 9 Jun 2026"
    subprocess.run([sys.executable, kat.ROOT/"tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, kat.ROOT/"scripts/prepare.py"], check=True)
    kat.stage(kat.BUILD)
    kat.check_stock()
    with tempfile.TemporaryDirectory(dir=kat.BUILD) as tmp:
        check(options.profile, Path(tmp), options.size)


if __name__ == "__main__":
    main()
