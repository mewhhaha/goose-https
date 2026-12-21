"""Compile a local, immutable reference with its pinned direct toolchain."""
from hashlib import sha256
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from native import BUILD, ROOT
from stage import FILES


def baseline(work, revision, digest, name="bench_worker", *, costs=False, profile="release"):
    data = subprocess.check_output(["git", "archive", revision], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(work, filter="data")
    (work/"build").mkdir()
    (work/"build"/"deps").symlink_to(BUILD/"deps")
    # The archived stage script verifies individual DD source digests.
    # Do not let a benchmark download a separate oracle on a cache hit.
    dest = work/"build"/"dd"
    dest.mkdir()
    for path in FILES:
        item = BUILD/"dd"/Path(path).name
        if item.is_file():
            (dest/item.name).write_bytes(item.read_bytes())
    env = dict(os.environ)
    if subprocess.run([sys.executable, "-B", work/"tests/check-tools.py"],
                      env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        tools = work/"build"/"tools"
        tools.mkdir()
        for cached in (BUILD/"tools").glob("*.tar.gz"):
            (tools/cached.name).symlink_to(cached)
        subprocess.run(["sh", "scripts/toolchain.sh"], cwd=work, check=True)
        bins = [str(p) for p in sorted(tools.glob("goose-to-wasm-*/bin"))] + [str(tools)]
        env["PATH"] = os.pathsep.join([*bins, env.get("PATH", "")])
    subprocess.run([sys.executable, "-B", "-c",
                    f"from native import build; build({profile!r}, {name!r}, costs={costs!r})"],
                   cwd=work/"tests/dd", env=env, check=True)
    binary = work/"build"/(name+"-tcp-"+profile+("-costs" if costs else ""))
    assert sha256(binary.read_bytes()).hexdigest() == digest
    return binary
