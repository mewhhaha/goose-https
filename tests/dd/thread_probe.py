"""Distinguish single-program support, a thread declaration and DD's queue."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

import affinity
from native import BUILD, GOOSEW, ROOT, linker


def probe(stage, profile, compilers, case, output):
    opt = "-O0" if profile == "fast" else "-O2"
    flags = ["--baseline"] if profile == "fast" else []
    wasm = stage / (case + ".wasm")
    subprocess.run([GOOSEW, ROOT / f"tests/dd/thread_{case}.goose", "--target",
                    "wasm-direct", "--wasm-memory64", "--wasm-fixed-regions", "--no-daemon", opt,
                    "--wasm-max-pages", "65535", "-o", wasm], check=True)
    blocked = False
    for name, compiler, options in compilers:
        elf = stage / (case + "-" + name)
        result = subprocess.run([compiler, wasm, "--backend", "x64", *options,
                                 *flags, "-o", elf], capture_output=True, text=True)
        message = result.stderr + result.stdout
        if result.returncode:
            if (name != "scheduler" and case != "control" and result.returncode == 4 and
                    'standalone executable import "goose"::"hardware_threads"' in message
                    and "params: [], results: [I64]" in message and "is not supported" in message):
                print(f"BLOCKED {profile} {name} {case}: {message.strip()}")
                blocked = True
                continue
            raise RuntimeError(message)
        if subprocess.check_output([elf], timeout=5) != output:
            raise RuntimeError(f"{profile} {name} {case} output mismatch")
        print("ok thread probe", profile, name, case)
    return blocked


def boundary(stage, profile, scheduler):
    """Isolate worker startup from all HTTPS, DD, and socket code."""
    opt = "-O0" if profile == "fast" else "-O2"
    flags = ["--baseline"] if profile == "fast" else []
    source = ROOT / "tests/dd/thread_size.goose"
    wasm = stage / "size.wasm"
    binary = stage / "size"
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages", "65535", opt, "-o", wasm],
                   check=True)
    subprocess.run([scheduler, wasm, "--backend", "x64", "--guard-pages", *flags,
                    "-o", binary], check=True)
    for packed in (65536, 65537, 156171, 262144, 262145):
        payload = bytes(i % 251 for i in range(packed - 8))
        run = subprocess.run([binary], input=payload, capture_output=True, timeout=7)
        expected = (0, payload, b"") if packed <= 262144 else (1, b"", b"Host: host failure\n")
        if (run.returncode, run.stdout, run.stderr) != expected:
            raise RuntimeError((profile, packed, run.returncode, len(run.stdout), run.stderr[:80]))
        print("ok shared scheduler", profile, packed, "startup",
              "accepted" if packed <= 262144 else "refused",
              "queue", "unreached" if packed > 262144 else "accepted" if packed <= 65536 else "refused")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    profile = parser.parse_args().profile
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    opt = "-O0" if profile == "fast" else "-O2"
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        extended = stage / "extended"
        extended.mkdir()
        driver = linker(extended, opt, bindings=affinity.install)
        affinity.check(driver, extended, profile)
        boundary(extended, profile, driver)
        compilers = [("standalone", "wtime-aot", []),
                     ("linux", linker(stage, opt), ["--guard-pages"]),
                     ("scheduler", driver, ["--guard-pages"])]
        # Always attempt every program. A successful marker alone cannot
        # establish that spawn, join or queue ownership work.
        blocked = [probe(stage, profile, compilers, case, output)
                   for case, output in (("control", b"capacity\n"),
                                        ("marker", b""), ("probe", b"received\n"))]
    return 77 if any(blocked) else 0


if __name__ == "__main__":
    sys.exit(main())
