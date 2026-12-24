"""D27. Isolate real DD declarations. Never link a stand-in or run a probe."""
import argparse
import ast
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import affinity
from native import BUILD, GOOSEW, ROOT, linker
from server_build import packages
from stage import REV

LINUX = "2e6084b41c638944f69b9021bc09fec5c42e05e9"
PROBE_SHA = "cce3f930952bf7fa6e8a2dbf7a26c80b259e64607064bad2dc4c86d6ae72f34c"
EXPECTED = {
    "http_perform": (11, "I64"), "http_size": (1, "I64"), "http_take": (3, ""),
    "http_authority": (4, "I64"), "http_cancel_set": (2, ""), "http_close": (0, ""),
    "evp_digest": (5, "I32"), "evp_hmac": (7, "I32"), "evp_gcm": (12, "I32"),
    "evp_pbkdf2": (8, "I32"), "evp_hkdf": (9, "I32"),
}


def compare_linux(repo):
    def source(path):
        return subprocess.check_output(["git", "-C", repo, "cat-file", "blob",
                                        LINUX+":"+path])

    raw = source("integration/full_dd_native.py")
    assert sha256(raw).hexdigest() == PROBE_SHA
    assert f'REV = "{REV}"' in source("integration/dd.py").decode().splitlines()
    table, = [ast.literal_eval(node.value) for node in ast.parse(raw).body
              if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "MISSING"]
    assert {k: v for k, v in table.items() if not k.startswith("dd_encoder_")} == EXPECTED
    contract = source("HOST_ABI.md").decode()
    rows = re.findall(r"^\| ((?:http|evp)_\w+) \| (\d+) \| (i32|i64|void) \|", contract, re.M)
    assert len(rows) == len(EXPECTED)
    assert {k: (int(n), "" if ret == "void" else ret.upper()) for k, n, ret in rows} == EXPECTED
    print("matched Linux full DD blocker inventory", LINUX, "DD", REV, flush=True)


def declarations(work):
    _, _, event = packages(work)
    assert event.dd.REV == REV
    src = event.dd.unpack_dd(work)/"src"
    found = {}
    for name in ("platform/http", "dd_outbound", "platform/crypto"):
        code = (src/(name+".goose")).read_text()
        for decl in re.findall(r"extern fn [^;]+;", code):
            symbol, = re.findall(r'= "([^"]+)";', decl)
            assert symbol not in found
            found[symbol] = decl
    assert found.keys() == EXPECTED.keys(), found.keys()
    return found


def isolate(work, symbol, decl, opt, flags, driver):
    # The expressions keep one extern reachable even under -O2. The ELF
    # must never be produced. There is no provider, key or network traffic.
    name, params = re.search(r"extern fn (\w+)\(([^)]*)\)", decl).groups()
    arguments = {"i64": "0", "const u8[:]": '""', "u8[:]": "dst[..]"}
    args = [arguments[p.split(":", 1)[1].strip()] for p in params.split(",") if p]
    argc, result = EXPECTED[symbol]
    bind = "let value = " if result else ""
    source = work/(symbol+".goose")
    source.write_text('import std;\n'+decl+'\nfn main() {\n    var dst: u8[64] = [0;64];\n'
                      + f'    {bind}{name}({", ".join(args)});\n}}\n')
    module = source.with_suffix(".wasm")
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--wasm-memory64", "--wasm-fixed-regions",
                    "--no-daemon", "--wasm-max-pages", "65535", opt, "-o", module],
                   timeout=30, check=True)
    expected = (f'standalone executable import "env"::"{symbol}" (FuncType {{ params: '
                f'[{", ".join(["I64"]*argc)}], results: [{result}] }}) is not supported')
    for label, compiler, options in (("original", "wtime-aot", []),
                                     ("scheduler", driver, ["--guard-pages"])):
        elf = work/(symbol+"-"+label+".elf")
        p = subprocess.run([compiler, module, "--backend", "x64", *flags, *options, "-o", elf],
                           timeout=30, capture_output=True, text=True)
        if p.returncode != 4 or elf.exists() or expected not in p.stderr+p.stdout:
            raise ValueError((label, symbol, p.returncode, p.stderr[-600:], p.stdout[-600:]))
    print("BLOCKED original and scheduler", symbol, argc, "i64 arguments, result", result or "()")


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--linux", type=Path)
    sources.add_argument("--manifest", action="store_true")
    args = parser.parse_args()
    if args.linux:
        compare_linux(args.linux)
    else:
        print("Local ABI manifest only. Private Linux Git comparison NOT RUN.", flush=True)
    subprocess.run([sys.executable, ROOT/"tests/check-tools.py"], check=True)
    opt = "-O0" if args.profile == "fast" else "-O2"
    flags = ["--baseline"] if args.profile == "fast" else []
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        decls = declarations(work)
        driver = linker(work, opt, bindings=affinity.install)
        for symbol, declaration in decls.items():
            isolate(work, symbol, declaration, opt, flags, driver)
    return 77


if __name__ == "__main__":
    sys.exit(main())
