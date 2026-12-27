"""Independent single-import contract check for the temporary Linux linker."""
import importlib.util
import os
import subprocess

from stage import ROOT


def runner():
    source = ROOT / "vendor/goose-linux/runner"
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=source, check=True)
    spec = importlib.util.spec_from_file_location("linux_build", source / "build.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def install(tree):
    helper = runner()
    helper.install_runner_bindings(tree)
    return helper


def fixture(result):
    # The standalone Goose expression can fold to 1. Construct a memory64
    # ABI fixture that has to invoke the import and print its i64 result.
    def section(tag, data):
        assert len(data) < 128
        return bytes([tag, len(data)]) + data

    types = bytes([3, 0x60, 0, 1, result, 0x60, 1, 0x7e, 0, 0x60, 0, 0])
    imports = (b"\x02\x05goose\x10hardware_threads\x00\x00"
               b"\x05goose\x09print_i64\x00\x01")
    extend = b"\xad" if result == 0x7f else b""  # i64.extend_i32_u for the wrong signature
    body = b"\x00\x10\x00" + extend + b"\x10\x01\x0b"
    return (b"\0asm\1\0\0\0" + section(1, types) + section(2, imports) +
            section(3, b"\1\2") + section(5, b"\1\4\1") +
            section(7, b"\1\6_start\0\2") +
            section(10, bytes([1, len(body)]) + body))


def check(driver, stage, profile):
    wasm = stage / "affinity.wasm"
    exe = stage / "affinity.elf"
    flags = ["--baseline"] if profile == "fast" else []
    command = [driver, wasm, "--backend", "x64", "--guard-pages", *flags, "-o", exe]
    wasm.write_bytes(fixture(0x7f))
    wrong = subprocess.run(command, capture_output=True, text=True, timeout=15)
    diagnostic = wrong.stdout + wrong.stderr
    if (wrong.returncode != 4 or '"goose"::"hardware_threads"' not in diagnostic
            or "results: [I32]" not in diagnostic or "is not supported" not in diagnostic):
        raise RuntimeError(f"unexpected i32 admission or diagnostic {diagnostic}")
    wasm.write_bytes(fixture(0x7e))
    subprocess.run(command, check=True, timeout=15)
    available = sorted(os.sched_getaffinity(0))
    for count in sorted({1, min(2, len(available)), len(available)}):
        allowed = available[:count]
        actual = subprocess.check_output(
            [exe], preexec_fn=lambda: os.sched_setaffinity(0, allowed), timeout=5)
        if int(actual) != count:
            raise RuntimeError((actual, count))
        print("ok typed hardware_threads", profile, count)
    if len(available) == 1:
        print("NOT RUN multi-CPU affinity, only one logical CPU available")
