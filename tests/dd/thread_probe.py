"""Return 77 only for a reproduced upstream queue blocker, never for a missing tool."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from native import BUILD, GOOSEW, ROOT, linker


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    profile = parser.parse_args().profile
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    opt = "-O0" if profile == "fast" else "-O2"
    flags = ["--baseline"] if profile == "fast" else []
    blocked = False
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        wasm = stage / "probe.wasm"
        subprocess.run([GOOSEW, ROOT / "tests/dd/thread_probe.goose", "--target",
                        "wasm-direct", "--wasm-memory64", "--no-daemon", opt,
                        "--wasm-max-pages", "65535", "-o", wasm], check=True)
        for name, compiler, options in [
            ("standalone", "wtime-aot", []),
            ("linux", linker(stage, opt), ["--guard-pages"]),
        ]:
            elf = stage / name
            result = subprocess.run([compiler, wasm, "--backend", "x64", *options,
                                     *flags, "-o", elf], capture_output=True, text=True)
            message = result.stderr + result.stdout
            if result.returncode:
                if ('standalone executable import "goose"::"hardware_threads"' in message
                        and "is not supported" in message):
                    print(f"BLOCKED {profile} {name}: {message.strip()}")
                    blocked = True
                    continue
                raise RuntimeError(message)
            if subprocess.check_output([elf], timeout=5) != b"received\n":
                raise RuntimeError(f"{profile} {name} queue message was lost")
            print("ok thread queue probe", profile, name)
    return 77 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
