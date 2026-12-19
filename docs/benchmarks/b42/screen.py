"""Measure full trusted file equality on the pinned public CA set."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile

sys.path.insert(0, "tests/dd")
from native import BUILD, GOOSEW, ROOT, install_file_equal, linker
from distro import package

REFERENCE = "0642e3cec631c9aa258b5b6c4da14c1152963f19"
BEFORE = "72a2e792a0c7542da70d352229cbf630f3b4c87a9052a03d85a92039c0191c44"
AFTER = "523639074f9255417966544a20ff3a2573da6824436e1d16240a927a8868136e"


def screen(work, profile):
    include = "integrations/dd/file_equal.inc"
    old = subprocess.check_output(["git", "show", f"{REFERENCE}:{include}"])
    new = (ROOT/include).read_bytes()
    assert sha256(old).hexdigest() == BEFORE and sha256(new).hexdigest() == AFTER

    def original(tree):
        install_file_equal(tree)
        source = tree/"src/aot/support/runner.goose"
        code = source.read_bytes()
        assert code.endswith(new)
        source.write_bytes(code[:-len(new)] + old)

    opt = "-O0" if profile == "fast" else "-O2"
    extra = ["--baseline"] if profile == "fast" else []
    module = work/"timing.wasm"
    shutil.copytree(ROOT/"vendor/goose-linux/linux", work/"linux")
    shutil.copyfile(Path(__file__).with_name("timing.goose"), work/"timing.goose")
    subprocess.run([GOOSEW, "timing.goose", "--target", "wasm-direct", "--wasm-memory64",
                    "--wasm-outline", "--no-daemon", opt, "-o", module], cwd=work, check=True)
    for name, binding in (("current", original), ("trial", install_file_equal)):
        tree = work/name
        tree.mkdir()
        driver = linker(tree, opt, probe=True, bindings=binding)
        binary = tree/"timing"
        subprocess.run([driver, module, "--backend", "x64", "--guard-pages", *extra,
                        "-o", binary], check=True)
        print(name, profile, sha256(binary.read_bytes()).hexdigest())

    _, _, certs = package()
    print("source", len(certs), sha256(certs).hexdigest())
    (work/"fixtures").mkdir()
    (work/"fixtures/bundle").write_bytes(certs)
    for i in range(6):
        order = ("trial", "current") if i % 2 else ("current", "trial")
        for name in order:
            command = [work/name/"timing", "--allow-files", "fixtures"]
            samples = subprocess.check_output(command, cwd=work, timeout=12).splitlines()
            times = list(map(int, samples))
            assert len(times) == 10 and min(times) > 0
            print("ns", profile, i+1, name, median(times), *times, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["release", "fast"])
    options = parser.parse_args()
    if not __debug__ or len(os.sched_getaffinity(0)) != 1:
        parser.error("use one logical CPU and enable assertions")
    subprocess.run([sys.executable, "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, "scripts/prepare.py"], check=True)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        screen(Path(tmp), options.profile)
