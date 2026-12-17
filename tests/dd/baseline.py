"""Compile a local, immutable reference with the same direct toolchain."""
from hashlib import sha256
import io
import subprocess
import sys
import tarfile

from native import BUILD, ROOT


def baseline(work, revision, digest, name="bench_worker"):
    data = subprocess.check_output(["git", "archive", revision], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(work, filter="data")
    (work/"build").mkdir()
    (work/"build"/"deps").symlink_to(BUILD/"deps")
    subprocess.run([sys.executable, "-B", "-c",
                    f"from native import build; build('release', {name!r})"],
                   cwd=work/"tests/dd", check=True)
    binary = work/"build"/(name+"-tcp-release")
    assert sha256(binary.read_bytes()).hexdigest() == digest
    return binary
