"""Optional feature probe only. No C headers or changes to the TLS provider."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

from native import BUILD, GOOSEW, ROOT, linker

REV = "5fa62c6577d1df4854e15cdd74c11fedf1a4b251"  # bigmongoose 0.9.5
SHA = "fe2d6a84fd77333700de67a158d6dbfc571ad38374c43218c323379ae1e090c6"
PROGRAM = """import cpu;
import std;
import os;
fn main() {
    if cpu::hardware_aes() && cpu::hardware_clmul() { write_stdout("capable"); }
    else { write_stdout("unavailable"); }
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, help="local copy of the exact cpu.goose pin")
    args = parser.parse_args()
    subprocess.run([sys.executable, ROOT/"tests/check-tools.py"], check=True)
    data = args.source.read_bytes() if args.source else subprocess.check_output([
        "curl", "-q", "--fail", "--silent", "--show-error", "--proto", "=https",
        f"https://raw.githubusercontent.com/SorinS/bigmongoose/{REV}/cpu.goose"])
    if sha256(data).hexdigest() != SHA:
        raise ValueError("unexpected provider source")
    blocked = False
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        (stage/"cpu.goose").write_bytes(data)
        source = stage/"check.goose"
        source.write_text(PROGRAM)
        wasm = source.with_suffix(".wasm")
        subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--wasm-memory64",
                        "--wasm-max-pages", "65535", "--no-daemon", "-O2", "-o", wasm], check=True)
        for name, tool in (("release", "wtime-aot"), ("DD", linker(stage, "-O2", probe=True))):
            dest = stage/name
            result = subprocess.run([tool, wasm, "--backend", "x64", "--guard-pages", "-o", dest],
                                    capture_output=True, text=True)
            if result.returncode:
                error = result.stderr + result.stdout
                if (result.returncode != 4 or 'import "env"::"gslc_cpu_crypto"' not in error
                        or "params: [], results: [I32]" not in error or "is not supported" not in error):
                    raise RuntimeError(error)
                print("BLOCKED", name, error.strip())
                blocked = True
                continue
            status = subprocess.check_output([dest], timeout=5)
            if status not in (b"capable", b"unavailable"):
                raise RuntimeError(f"unexpected capability response from {name}")
            blocked |= status != b"capable"
            print(name, status.decode(), "feature detection only, cryptography NOT TESTED")
    return 77 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
