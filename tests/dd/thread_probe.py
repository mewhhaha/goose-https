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
                    "wasm-direct", "--wasm-memory64", "--no-daemon", opt,
                    "--wasm-max-pages", "65535", "-o", wasm], check=True)
    blocked = False
    for name, compiler, options in compilers:
        elf = stage / (case + "-" + name)
        result = subprocess.run([compiler, wasm, "--backend", "x64", *options,
                                 *flags, "-o", elf], capture_output=True, text=True)
        message = result.stderr + result.stdout
        if result.returncode:
            function, params = (("thread_spawn", "I32, I64, I32, I32")
                                if name == "affinity" else ("hardware_threads", ""))
            if (case != "control" and result.returncode == 4 and
                    f'standalone executable import "goose"::"{function}"' in message
                    and f"params: [{params}], results: [I64]" in message and "is not supported" in message):
                print(f"BLOCKED {profile} {name} {case}: {message.strip()}")
                blocked = True
                continue
            raise RuntimeError(message)
        if subprocess.check_output([elf], timeout=5) != output:
            raise RuntimeError(f"{profile} {name} {case} output mismatch")
        print("ok thread probe", profile, name, case)
    return blocked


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
        compilers = [("standalone", "wtime-aot", []),
                     ("linux", linker(stage, opt), ["--guard-pages"]),
                     ("affinity", driver, ["--guard-pages"])]
        # Always attempt every program. A successful marker alone cannot
        # establish that spawn, join or queue ownership work.
        blocked = [probe(stage, profile, compilers, case, output)
                   for case, output in (("control", b"capacity\n"),
                                        ("marker", b""), ("probe", b"received\n"))]
    return 77 if any(blocked) else 0


if __name__ == "__main__":
    sys.exit(main())
