"""Compile a host-boundary check against pinned wtime Goose WASI modules."""
import argparse
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test import BUILD, ROOT, REQUEST, certificates, compile_test, exchange_with

REV = "e1b9931ede782f70a7f6e3852e88a7622cad3455"


def checkout():
    repo = BUILD / "deps/wtime"
    repo.mkdir(parents=True, exist_ok=True)
    git = ["git", "-C", repo]
    if not (repo / "HEAD").exists():
        subprocess.run([*git, "init", "-q", "--bare"], check=True)
    if subprocess.run([*git, "cat-file", "-e", REV], stderr=subprocess.DEVNULL).returncode:
        subprocess.run([*git, "fetch", "--depth=1", "--no-tags",
                        "https://github.com/mewhhaha/wtime.git", REV], check=True)
    return repo


def stage():
    git = ["git", "-C", checkout()]
    data = subprocess.check_output([*git, "archive", REV, "src"])
    with tarfile.open(fileobj=BytesIO(data)) as archive:
        for entry in archive:
            path = Path(entry.name).relative_to("src")
            if not entry.isfile() or path.suffix != ".goose" or len(path.parts) < 2:
                continue
            if ".." in path.parts or path.is_absolute():
                raise ValueError(path)
            dest = BUILD / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.extractfile(entry).read())
    shutil.copyfile(ROOT / "integrations/wtime/bridge.goose", BUILD / "bridge.goose")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], default="release")
    profile = parser.parse_args().profile
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT / "scripts/prepare.py"], check=True)
    stage()
    command = compile_test("bridge_test", "aot", profile, ROOT / "tests/wtime", reachable=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        reply = (b"HTTP/1.1 200 OK\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n"
                 b"Content-Length: 3\r\n\r\nx\x00y")
        for mode in ["p2", "p3", "bad"]:
            reject = mode == "bad"
            exchange_with(command, directory, "wtime host boundary " + mode, [reply],
                          b"rejected\n" if reject else b"collected\n",
                          roots="unrelated" if reject else "ca", option=mode,
                          request_bytes=REQUEST.replace(b"X-Test", b"x-test"), reject=reject)
    print("NOT RUN guest component dispatch, live resolver or reactor, Rust host parity")


if __name__ == "__main__":
    main()
