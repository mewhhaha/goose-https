"""Check the direct guest's supported outlining and bundled-host switches."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, "tests/dd")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"b40"))
from screen import check, digest, fixture, negative_chains
from b17 import B20, BUILDS, STOCK
from bench import LARGE
from native import BUILD, GOOSEW, build, install_file_equal, linker
from persistent import paired
from reference import build_reference, FIXED
from stage import DD
import provider_cost as kat

FLAGS = {
    "selected": ["--wasm-outline"],
    "inline": [],
    "bundled": ["--wasm-outline", "--wasm-bundled-host"],
    "both": ["--wasm-bundled-host"],
}


def compile_module(name, mode, profile, dest):
    source = BUILD/(name+".goose")
    subprocess.run([GOOSEW, source, *FLAGS[mode], "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "65535",
                    "-O0" if profile == "fast" else "-O2", "-o", dest], cwd=BUILD, check=True)


def assemble(compiler, wasm, native, profile):
    options = ["--baseline"] if profile == "fast" else []
    subprocess.run([compiler, wasm, "--backend", "x64", "--guard-pages",
                    *options, "-o", native], check=True)


def vectors(work, profile):
    assert kat.__version__ == "43.0.0" and kat.backend.openssl_version_text() == "OpenSSL 3.5.7 9 Jun 2026"
    subprocess.run([sys.executable, kat.ROOT/"tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, kat.ROOT/"scripts/prepare.py"], check=True)
    kat.stage(BUILD)
    kat.check_stock()
    shutil.copyfile(Path(kat.__file__).with_suffix(".goose"), BUILD/"provider_cost.goose")
    for mode in FLAGS:
        wasm, binary = work/(mode+".wasm"), work/mode
        compile_module("provider_cost", mode, profile, wasm)
        assemble("wtime-aot", wasm, binary, profile)
        if mode == "selected":
            data = kat.ROOT/"docs/benchmarks/b24"/(profile+".txt")
            assert digest(binary) == data.read_text().split()[2]
        for kind in (0, 1, 2):
            # Each worker checks negatives, erasure for records, and 25 positive outputs.
            packet = bytes([kind]) + (kat.WIRE if kind == 0 else kat.SIG)
            raw = subprocess.check_output([binary], input=packet, timeout=60)
            assert len(raw) == 200 and all(int.from_bytes(raw[i:i+8],"little") for i in range(0,200,8))
        print("PASS vectors", profile, mode, digest(wasm), digest(binary), flush=True)


def worker(work, profile, requested):
    current = build(profile, "bench_worker")
    assert digest(current) == BUILDS[B20][profile, False]
    build_reference()
    stock = DD / "transport"
    assert digest(stock) == STOCK
    link = work/"link"
    link.mkdir()
    driver = linker(link, "-O0" if profile == "fast" else "-O2", probe=True, bindings=install_file_equal)
    fixture(work/"checks")
    negative_chains(work/"checks")
    known = {}
    trial = None
    for mode in FLAGS:
        if requested and mode not in ("selected", requested):
            continue
        wasm, binary = work/(mode+".wasm"), work/mode
        compile_module("bench_worker", mode, profile, wasm)
        assemble(driver, wasm, binary, profile)
        if mode == "selected":
            assert digest(binary) == digest(current)
            assert digest(wasm) == digest(current.with_suffix(".wasm"))
        print("WORKER", profile, mode, digest(wasm), digest(binary), wasm.stat().st_size,
              binary.stat().st_size, flush=True)
        if digest(binary) in known:
            print("IDENTICAL", profile, mode, known[digest(binary)], flush=True)
            continue
        known[digest(binary)] = mode
        check(binary, work/"checks")
        print("PASS worker", profile, mode, "7 TLS rejections, truncation, cancellation, timeout, 8 serial bodies",
              flush=True)
        if mode == requested:
            trial = binary
    if not requested:
        return
    if not trial:
        raise SystemExit("no distinct candidate")
    fixture(work/"measured")
    print("profile", profile, "control", B20, digest(current), "candidate", digest(trial),
          "curl", digest(stock), flush=True)
    for index in range(6):
        print(f"round={index+1} published=True instrumented=False borrow=False", flush=True)
        for reply in (FIXED, LARGE):
            for keep in (False, True):
                paired(work/"measured", trial, keep, 24, reply, False, None, current,
                       revision=B20, rotation=index)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["release", "fast"])
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--vectors", action="store_true")
    modes.add_argument("--workers", action="store_true")
    modes.add_argument("--measure", choices=list(FLAGS)[1:])
    options = parser.parse_args()
    if not __debug__ or len(os.sched_getaffinity(0)) != 1:
        parser.error("use taskset with one CPU and enable assertions")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        if options.vectors:
            vectors(Path(tmp), options.profile)
        else:
            worker(Path(tmp), options.profile, options.measure)


if __name__ == "__main__":
    main()
