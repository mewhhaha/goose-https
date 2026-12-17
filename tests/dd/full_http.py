"""D28. Apply the opt-in HTTP registration to the pinned private Linux L56 gate."""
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


def require_link(code, exercise):
    # The original L56 gate requires a specific failure. Replace just that
    # expectation when both providers are selected. Keep its raw Wasm
    # imports, static ELF, compiler trace and registered guest audit.
    code = replace(code, '        trace = work/"compile.trace"', '        assert https is not None and len(missing) == 5\n        missing = {}\n        trace = work/"compile.trace"')
    start = code.index('        if p.returncode != 4')
    end = code.index('        tools = native_audit.check_compiler',start)
    code = code[:start]+"""        if p.returncode != 0 or lines or not (stage/"native.elf").exists():
            raise SystemExit(f"registered link failed {p.returncode} {p.stderr[-3500:]!r}")
        native_audit.static_elf(stage/"native.elf")
        server = subprocess.run([stage/"native.elf","--","--help"],cwd=work,env={},
                                capture_output=True,timeout=15,check=True)
        assert not server.stderr and server.stdout.startswith(b"Usage: dd_server "),server
        print("Full static DD ELF, --help passed with empty environment",flush=True)
"""+code[end:]
    start = code.index('        print("::warning::BLOCKED')
    end = code.index('if __name__ ==',start)
    checks = '        print("All eleven DD HTTP and EVP call sites bound",flush=True)\n'
    if exercise:
        checks += """        subprocess.run([sys.executable, "-uB", os.environ["JS_CASES"],
                        "--profile", os.environ["JS_PROFILE"], "--registered", stage/"native.elf"],
                       cwd=work,check=True,timeout=100)
"""
    return code[:start]+checks+"\n"+code[end:]


def run(profile, linux, codecs, sqlite, *, webcrypto=False, exercise=False, sockets=False):
    if sockets and not exercise:
        raise ValueError("the socket probe requires the full instrumented gate")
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
        # L56 owns the --https selector. Test this checkout at its registration
        # point instead of staging its older HTTP-only archive a second time.
        code = replace(path.read_text(), '            http_registration.install(work, https, tree)',
                       '            subprocess.run([sys.executable, "-B", os.environ["REGISTER_HTTP"], tree], check=True)')
        if webcrypto:
            code = require_link(code, exercise)
        path.write_text(code)
        env = dict(os.environ, GOOSE_OPT="-O0" if profile == "fast" else "-O2",
                   GOOSEW_DAEMON="0", TMPDIR=str(tree), BUILD_OUT=str(cache),
                   REGISTER_HTTP=str(Path(__file__).with_name("register_evp.py" if webcrypto else "register_http.py").resolve()))
        if exercise:
            env.update(REGISTER_HTTP=str(Path(__file__).with_name("full_js.py").resolve()),
                       JS_CASES=str(Path(__file__).with_name("js_fetch.py").resolve()),JS_PROFILE=profile)
        # Cache only verified downloads, on the same filesystem as TMPDIR.
        # L56 restricts its writable socket probe to the disposable selector.
        # require_link above still enforces a complete native link and all
        # audits when the registered providers are selected.
        options = ["--check-blocker","--sockets"] if sockets else ([] if webcrypto else ["--check-blocker"])
        subprocess.run([sys.executable,"-B",path,*options,
                        sqlite.resolve(),codecs.resolve(),"--https",ROOT],
                       cwd=tree, env=env, check=True, timeout=660)
    if webcrypto:
        return 0
    print("BLOCKED full DD after HTTP registration. Five WebCrypto imports remain.", flush=True)
    return 77


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["fast","release"])
    parser.add_argument("--sources", required=True, nargs=3, type=Path, metavar=("LINUX","CODECS","SQLITE"))
    parser.add_argument("--webcrypto", action="store_true",help="Require the complete registered link")
    parser.add_argument("--exercise-js",action="store_true",help="Add test-only JS entry to the registered build")
    parser.add_argument("--sockets", action="store_true",help="Run L56's disposable socket probe in place of the KV probe")
    args = parser.parse_args()
    if args.sockets and not args.exercise_js:
        parser.error("--sockets requires --exercise-js")
    if args.exercise_js and not args.webcrypto:
        parser.error("--exercise-js requires --webcrypto")
    sys.exit(run(args.profile, *args.sources, webcrypto=args.webcrypto,exercise=args.exercise_js,sockets=args.sockets))
