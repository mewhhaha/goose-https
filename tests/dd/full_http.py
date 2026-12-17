"""D28. Apply the opt-in HTTP registration to the pinned private Linux L51 gate."""
import argparse
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from dd_abi import LINUX, compare_linux
from register_http import replace
from stage import ROOT


def run(profile, linux, codecs, sqlite):
    compare_linux(linux)
    data = subprocess.check_output(["git", "-C", linux, "archive", LINUX])
    cache = ROOT/"build"/"l51-inputs"
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"build") as tmp:
        tree = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(tree, filter="data")
        (tree/"build").symlink_to(cache)
        path = tree/"integration/full_dd_native.py"
        code = replace(path.read_text(), "    with tempfile.TemporaryDirectory() as tmp:", """    assert codecs is not None
    missing = {k:v for k,v in missing.items() if not k.startswith("http_")}
    assert len(missing) == 5 and all(k.startswith("evp_") for k in missing)
    with tempfile.TemporaryDirectory() as tmp:""")
        code = replace(code, '        trace = work/"compile.trace"',
                       '        subprocess.run([sys.executable, "-B", os.environ["REGISTER_HTTP"], tree], check=True)\n'
                       '        trace = work/"compile.trace"')
        path.write_text(code)
        env = dict(os.environ, GOOSE_OPT="-O0" if profile == "fast" else "-O2",
                   GOOSEW_DAEMON="0", TMPDIR=str(tree), BUILD_OUT=str(cache),
                   REGISTER_HTTP=str(Path(__file__).with_name("register_http.py").resolve()))
        # Cache only verified downloads, on the same filesystem as TMPDIR.
        subprocess.run([sys.executable,"-B",path,"--check-blocker",sqlite.resolve(),codecs.resolve()],
                       cwd=tree, env=env, check=True, timeout=660)
    print("BLOCKED full DD after HTTP registration. Five WebCrypto imports remain.", flush=True)
    return 77


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["fast","release"])
    parser.add_argument("--sources", required=True, nargs=3, type=Path, metavar=("LINUX","CODECS","SQLITE"))
    args = parser.parse_args()
    sys.exit(run(args.profile, *args.sources))
