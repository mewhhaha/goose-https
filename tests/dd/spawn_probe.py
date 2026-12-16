"""P4 disposable startup-packet experiment. Never used by the transport."""
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import affinity
from native import BUILD, GOOSEW, ROOT, linker


def install(stage):
    affinity.install(stage)
    source = stage / "src/aot/support/runner.goose"
    text = source.read_text()
    guard = "    if contained != 0 || buffer_get(ctx+8) != 0 || len > GL_PACKET { host_fail(); }"
    if text.count(guard) != 1 or "const GL_PACKET: i64 = 65536;" not in text:
        raise RuntimeError("recheck scheduler startup support and remove the experiment")
    # Only the spawn packet copied from the parent's private snapshot.
    # Do not touch queue capacity, ordinary packet checks or allocation.
    source.write_text(text.replace(guard, '''    if contained != 0 || buffer_get(ctx+8) != 0 || len > 262144 { host_fail(); }
    var size_bytes: u8[4] = [0; 4];
    for i in 4 { size_bytes[i] = (len >> i*8) as! u8; }
    if sys_write(2,size_bytes) != 4 { host_fail(); }'''))


@contextmanager
def pair(binary, profile):
    # Exact same worker Wasm for unmodified and diagnostic bindings.
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        opt = "-O0" if profile == "fast" else "-O2"
        driver = linker(stage, opt, bindings=install)
        flags = ["--baseline"] if profile == "fast" else []
        probe = stage / "dd-startup-experiment"
        subprocess.run([driver, binary.with_suffix(".wasm"), "--backend", "x64",
                        "--guard-pages", *flags, "-o", probe], check=True)
        yield probe


def boundary(stage, profile, scheduler):
    """Isolate worker startup from all HTTPS, DD, socket and queue code."""
    opt = "-O0" if profile == "fast" else "-O2"
    flags = ["--baseline"] if profile == "fast" else []
    source = ROOT / "tests/dd/thread_size.goose"
    wasm = stage / "size.wasm"
    binary = stage / "size"
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "65535", opt, "-o", wasm],
                   check=True)
    subprocess.run([scheduler, wasm, "--backend", "x64", "--guard-pages", *flags,
                    "-o", binary], check=True)
    with pair(binary, profile) as experiment:
        for packed in (65536, 65537, 156171, 262144, 262145):
            # The pinned compiler packs one eight-byte length then data.
            payload = bytes(i % 251 for i in range(packed - 8))
            for exe, cap in ((binary, 65536), (experiment, 262144)):
                p = subprocess.run([exe], input=payload, capture_output=True, timeout=7)
                if packed > cap:
                    expected = (1, b"", b"Host: host failure\n")
                else:
                    diagnostic = struct.pack("<I", packed) if exe == experiment else b""
                    expected = (0, payload, diagnostic)
                if (p.returncode, p.stdout, p.stderr) != expected:
                    raise RuntimeError((profile, exe.name, packed, p.returncode,
                                        len(p.stdout), p.stderr[:80]))
            print("ok startup boundary", profile, packed,
                  "scheduler", "accepted" if packed <= 65536 else "refused",
                  "experiment", "accepted" if packed <= 262144 else "refused")
