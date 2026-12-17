"""D28. Apply the opt-in HTTP registration to the pinned private Linux L59 gate."""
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


def run(profile, linux, codecs, sqlite, *, webcrypto=False, exercise=False, sockets=False, persist=False):
    if (sockets and persist) or ((sockets or persist) and not exercise) or (exercise and not webcrypto):
        raise ValueError("choose one companion with the full instrumented gate")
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
        # Retain the complete L59 positive link, audits and persistent
        # server. Supply our own checkout at its two provider hooks.
        code = replace(path.read_text(), '            http_registration.install(work, https, tree, exercise)',
                       '            subprocess.run([sys.executable, "-B", os.environ["REGISTER_HTTP"], tree], check=True)')
        if exercise:
            code = replace(code,'                http_registration.exercise_js(work,server)',
                           """                subprocess.run([sys.executable,"-uB",os.environ["JS_CASES"],
                                "--profile",os.environ["JS_PROFILE"],"--registered",server],
                                cwd=work,check=True,timeout=180)""")
        if persist:
            code = replace(code,'            live_registered.install(tree)',
                           """            live_registered.install(tree)
            subprocess.run([sys.executable,"-B",os.environ["STORE_SETUP"],tree],check=True)""")
            code = replace(code,'            if exercise:', """                subprocess.run([sys.executable,"-uB",os.environ["STORE_CASES"],
                                os.environ["JS_PROFILE"],server,dd.ROOT/"integration"],
                                cwd=work,check=True,timeout=120)
            if exercise:""")
        if not webcrypto:
            # Negative control alone expects exactly the five EVP imports.
            code = replace(code,'            missing = {}','            assert len(missing) == 5')
            code = replace(code,'        if not args.check_blocker:', '        if missing != {k:v for k,v in MISSING.items() if k.startswith("evp_")}:')
        path.write_text(code)
        env = dict(os.environ, GOOSE_OPT="-O0" if profile == "fast" else "-O2",
                   GOOSEW_DAEMON="0", TMPDIR=str(tree), BUILD_OUT=str(cache),
                   REGISTER_HTTP=str(Path(__file__).with_name("register_evp.py" if webcrypto else "register_http.py").resolve()))
        if exercise:
            env.update(REGISTER_HTTP=str(Path(__file__).with_name("full_js.py").resolve()),
                       JS_CASES=str(Path(__file__).with_name("js_fetch.py").resolve()),JS_PROFILE=profile)
        if persist:
            env.update(STORE_SETUP=str(Path(__file__).with_name("register_store.py").resolve()),
                       STORE_CASES=str(Path(__file__).with_name("store_cases.py").resolve()))
        # Cache only verified downloads, on the same filesystem as TMPDIR.
        options = ["--exercise-js"] if exercise else []
        if sockets:
            options.append("--sockets")
        if persist:
            options.append("--persist")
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--persist", action="store_true",help="Run L59 authenticated deployment, restart and rollback")
    mode.add_argument("--sockets", action="store_true",help="Run L59's disposable socket probe in place of the KV probe")
    args = parser.parse_args()
    if (args.persist or args.sockets) and not args.exercise_js:
        parser.error("companion probe requires --exercise-js")
    if args.exercise_js and not args.webcrypto:
        parser.error("--exercise-js requires --webcrypto")
    sys.exit(run(args.profile, *args.sources, webcrypto=args.webcrypto,exercise=args.exercise_js,sockets=args.sockets,persist=args.persist))
