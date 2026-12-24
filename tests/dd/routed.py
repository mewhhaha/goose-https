"""Separate compatibility gate for the routed host. Never a TLS benchmark."""
import argparse
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from native import BUILD, GOOSEW, ROOT, build
from bench import read_exact


def check(profile):
    binary = build(profile, "routed")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        shutil.copyfile(ROOT/"integrations/dd/resolver.goose", stage/"resolver.goose")
        shutil.copyfile(ROOT/"tests/dd/check_resolver.goose", stage/"check_resolver.goose")
        opt = "-O0" if profile == "fast" else "-O2"
        subprocess.run([GOOSEW, stage/"check_resolver.goose", "--target", "wasm-direct",
                        "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages", "65535", "--no-daemon", opt,
                        "-o", stage/"check.wasm"], check=True)
        flags = ["--baseline"] if profile == "fast" else []
        subprocess.run(["wtime-aot", stage/"check.wasm", "--backend", "x64",
                        "--guard-pages", *flags, "-o", stage/"check"], check=True)
        subprocess.run([stage/"check"], check=True, timeout=5)
    with socket.socket(socket.AF_INET6) as listener, socket.socket(socket.AF_INET6) as route:
        listener.bind(("::1", 0))
        listener.listen(1)
        route.settimeout(5)
        route.connect(listener.getsockname())
        peer, _ = listener.accept()
        peer.settimeout(6)
        cancel, signal = socket.socketpair()
        with peer, cancel, signal:
            fds = route.fileno(), cancel.fileno()
            with subprocess.Popen([binary, "--", *map(str, fds)], pass_fds=fds) as proc:
                route.close()
                request = (b"GET /check HTTP/1.1\r\nHost: [::1]:8080\r\nConnection: close\r\n"
                           b"Accept-Encoding: deflate, gzip, br, zstd\r\n\r\n")
                assert read_exact(peer, len(request)) == request
                peer.sendall(b"HTTP/1.0 200 OK\r\n\r\nx\x00y")
                peer.shutdown(socket.SHUT_WR)
                assert peer.recv(1) == b""
                assert proc.wait(timeout=7) == 0


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    check(parser.parse_args().profile)
