"""Trusted Linux x64 runner for DD. Never link these imports into guest code."""
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from time import perf_counter

from stage import ROOT, stage_worker

sys.path.insert(0, str(ROOT / "tests"))
from test import BUILD, GOOSEW
from wtime.check import REV, checkout


def linker(stage, opt):
    # Use the same support build as goose-linux. The release wtime-aot
    # bootstraps this private linker but cannot resolve wt_socket itself.
    data = subprocess.check_output(["git", "-C", checkout(), "archive", REV, "src", "scripts"])
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(stage, filter="data")
    spec = importlib.util.spec_from_file_location("wtime_build", stage / "scripts/build.py")
    wtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wtime)
    driver = stage / "wtime-aot"
    wtime.build_goose(str(GOOSEW), "src/wtime_aot.goose", [
        "--target", "wasm-direct", "--wasm-memory64", "--wasm-max-pages",
        wtime.AOT_PAGES, "--no-daemon", opt, "-o", str(driver.with_suffix(".wasm")),
    ], runner=True)
    subprocess.run(["wtime-aot", driver.with_suffix(".wasm"), "--backend", "x64",
                    "-o", driver.with_suffix(".elf")], check=True)
    driver.with_suffix(".elf").chmod(0o700)
    wtime.write_launcher(driver, "wtime-aot.elf")
    return driver


def build(profile, name="worker"):
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT / "scripts/prepare.py"], check=True)
    stage_worker()
    vendor = ROOT / "vendor/goose-linux"
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=vendor, check=True)
    for path in (vendor / "SHA256SUMS").read_text().splitlines():
        source = vendor / path.split()[1]
        (BUILD / "linux").mkdir(exist_ok=True)
        shutil.copyfile(source, BUILD / "linux" / source.name)
    source = BUILD / (name + ".goose")
    shutil.copyfile(ROOT / "tests/dd" / source.name, source)
    binary = BUILD / f"{name}-tcp-{profile}"
    module = binary.with_suffix(".wasm")
    opt = "-O0" if profile == "fast" else "-O2"
    native = ["--baseline"] if profile == "fast" else []
    start = perf_counter()
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "65535", opt, "-o", module],
                   cwd=BUILD, check=True)
    middle = perf_counter()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        driver = linker(Path(tmp), opt)
        linked = perf_counter()
        subprocess.run([driver, module, "--backend", "x64", "--guard-pages",
                        *native, "-o", binary], check=True)
    print(f"{name} {profile} goosew {middle-start:.3f}s linker {linked-middle:.3f}s "
          f"native {perf_counter()-linked:.3f}s {binary.stat().st_size} bytes", flush=True)
    return binary
