"""Exercise both file buffers and the launcher's grant boundary together."""
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import affinity
import native


def install(tree):
    native.install_file_equal(tree, affinity.install(tree))
    # Test-only assertion in a disposable linker. A read-first workload can
    # appear correct with aliased buffers because the larger mapping wins.
    backend = tree / "src/aot/x64_process.goose"
    code = backend.read_text()
    marker = "    x64_bind(a, have_buf);"
    if code.count(marker) != 1:
        raise ValueError("review dd_file_equal buffer probe")
    backend.write_text(code.replace(marker, marker + """
    x64_mov_rm(a, true, RAX, R15, FILE_BUFFER);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_E, mismatch);
    x64_cmp_rr(a, true, RAX, RBP);
    x64_jcc(a, CC_E, mismatch);"""))
    # wtime v0.18.64 reads most files straight into guest memory and keeps
    # its file buffer for the rest. Take that path, so that both are in use.
    support = tree / "src/aot/support/process.goose"
    code = support.read_text()
    marker = "let dst = reserve_guest(control, stat[6]);"
    if code.count(marker) != 1:
        raise ValueError("review the file buffer path")
    support.write_text(code.replace(marker, "let dst: i64 = 0;"))


def exercise(stage, profile):
    opt = "-O0" if profile == "fast" else "-O2"
    source = Path(__file__).with_name("context_probe.goose").resolve()
    wasm, exe = stage / "probe.wasm", stage / "probe"
    subprocess.run([native.GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages",
                    "65535", opt, "-o", wasm], check=True)
    driver = native.linker(stage, opt, bindings=install)
    flags = ["--baseline"] if profile == "fast" else []
    subprocess.run([driver, wasm, "--backend", "x64", "--guard-pages", *flags, "-o", exe], check=True)
    payload = stage / "payload"
    payload.write_bytes(bytes(range(256)) * 512 + b"!")
    for count, status, output in [(56, 0, b"ok\n"), (57, 2, b"")]:
        grants = [arg for i in range(count) for arg in ("--allow-env", f"K{i}")]
        with payload.open("rb") as stream:
            p = subprocess.run([exe, "--allow-files", ".", *grants], cwd=stage,
                               stdin=stream, capture_output=True, timeout=10)
        if (p.returncode, p.stdout) != (status, output):
            raise AssertionError((count, p.returncode, p.stdout, p.stderr))
    print("ok", profile, "file buffers, EOF, mismatch and 56/57 grants")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], required=True)
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp), parser.parse_args().profile)
