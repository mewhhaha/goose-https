"""Separate B17 provider compatibility probe. Never link a substitute import."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from accelerator import BLOCKS, PROGRAM, REV, SHA
from native import BUILD, GOOSEW, ROOT, linker

MODULES = {
    "cpu": SHA,
    "ct": "5b1e7daddf7b86c1580cfd9ae5cb7ebcfb76d1d07cfb7a8eb02db8242c16f5b9",
    "aes": "2acc4993c585df6c0a066f9afd93669859398170e1e30d6677272886b92ace0e",
    "gcm": "911365fed36411f92fe5bebdafdf3f360e338fe7aa0716fa315b109e3437b713",
}
EXTRA = {
    "v2026.6-10": ("0.17.3",
        "67f4fc615e4c893228ff67be5909f1136bef8f15d9ea2c34eebf84d27c669515",
        "1deab92ba3a9646b01842be5ae53f438ba1f71939bc87cf5ef86247079be3782"),
    "v2026.6-11": ("0.18.4",
        "58355753c6495a1f665a7d21962494d2a4be370b90694549dd3ca0068cd74690",
        "64f603542420effd8f6cb0c7662f222f5d6f43ad0f2180dff596b1330d8a3630"),
    "v2026.6-13": ("0.18.28",
        "44e0a48ebb3d7b289eddf16eaeb57801012119ae96399716d53d74c8b66e394b",
        "ab9706ebf145542633a289c489e10a5e0f400505020668605b8865613c991ab0"),
}


def check(path, digest):
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"unexpected digest for {path.name}")
    return path.resolve()


def inputs(stage, source):
    for name, digest in MODULES.items():
        path = stage / (name + ".goose")
        if source:
            shutil.copyfile(source / path.name, path)
        else:
            subprocess.run(["curl", "-q", "-fsS", "--proto", "=https", "--retry", "3",
                            f"https://raw.githubusercontent.com/SorinS/bigmongoose/{REV}/{path.name}",
                            "-o", path], check=True)
        check(path, digest)
    (stage/"feature.goose").write_text(PROGRAM)
    (stage/"bulk.goose").write_text(BLOCKS)


def link(tool, module, opt, binary, label, expected_rejection):
    mode = ["--baseline"] if opt == "-O0" else []
    result = subprocess.run([tool, module, "--backend", "x64", "--guard-pages",
                             *mode, "-o", binary], capture_output=True, text=True)
    if not result.returncode:
        return True
    error = result.stderr + result.stdout
    symbols = re.findall(r'import "env"::"(gslc_[a-z0-9_]+)" .*is not supported', error)
    if not expected_rejection or result.returncode != 4 or symbols != [expected_rejection]:
        raise RuntimeError(label + " " + error)
    print("BLOCKED", label, error.strip())
    return False


def probe(stage, compiler, tools, opt, *, shipped, portable, bundled=False, audit=False, link_each=False):
    expected = AESGCM(bytes(range(32))).encrypt(bytes(range(32, 44)),
        bytes(range(256))*64 + b"\x17", bytes.fromhex("1703034011"))
    shutil.copyfile(Path(__file__).with_name("provider.goose"), stage/"provider.goose")
    blocked = False
    cases = ["provider"] if shipped else ["provider", "feature", "bulk"]
    if portable and not shipped:
        # Use the provider's own comparison switch. Leave the feature
        # query, branches, import set and all provider sources intact.
        harness = (stage/"provider.goose").read_text()
        marker = "    let g = bignum::gcm_init(key);"
        if harness.count(marker) != 1:
            raise ValueError("review the AES-GCM entry point")
        (stage/"portable.goose").write_text(harness.replace(
            marker, "    bignum::aes_soft_only = true;\n" + marker))
        cases.append("portable")
    isolated = ()
    if link_each and not shipped:
        if not audit:
            raise ValueError("single-import probes require type checks")
        import provider_imports
        isolated = provider_imports.isolate(stage)
        cases.extend(isolated)
    for case in cases:
        module = stage / (case + ".wasm")
        subprocess.run([compiler, stage/(case+".goose"), "--target", "wasm-direct",
                        "--wasm-memory64", "--wasm-max-pages", "65535", "--no-daemon",
                        *(["--wasm-bundled-host"] if bundled else []), opt, "-o", module], check=True)
        if audit:
            import provider_imports
            count = provider_imports.check(module, case, shipped)
            print("IMPORTS", opt, tools[0][0], "0.9.1" if shipped else "0.9.5", case, count)
        for name, tool in tools:
            binary = stage / (name+"-"+case)
            label = f"{opt} {name} {'0.9.1' if shipped else '0.9.5'} {case}"
            symbol = case if case in isolated else ("gslc_gcm_blocks" if case == "bulk" else "gslc_cpu_crypto")
            if not link(tool, module, opt, binary, label, None if shipped else symbol):
                blocked = True
            elif case == "bulk" or case in isolated:
                print("LINK ONLY", label)  # reachability check uses synthetic state
            else:
                output = subprocess.check_output([binary], timeout=10)
                if case in ("provider", "portable"):
                    if output != expected:
                        raise ValueError(label + " ciphertext or tag mismatch")
                    print("PASS", label, "full vector, corrupt ciphertext/tag rejection and erasure")
                else:
                    if output not in [b"capable", b"unavailable"]:
                        raise ValueError(label + " bad feature result")
                    blocked |= output != b"capable"
                    print(label, output.decode())
    return blocked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, help="local bigmongoose v0.9.5 directory")
    parser.add_argument("--extra", type=Path, help="directory with one verified supplemental pair")
    parser.add_argument("--portable", action="store_true",
                        help="also try 0.9.5's built-in software-only comparison mode")
    parser.add_argument("--imports", action="store_true", help="check the reachable typed provider imports")
    parser.add_argument("--link-each", action="store_true", help="link each typed provider import separately")
    parser.add_argument("--goose-crypto", type=Path, help="also check a pinned goose-crypto 0.9.9 tree")
    parser.add_argument("--bundled-host", action="store_true", help="request goosew's bundled Wasm host mode")
    args = parser.parse_args()
    if args.link_each and not args.imports:
        parser.error("--link-each requires --imports")
    if args.goose_crypto and not (args.imports and args.link_each and args.portable):
        parser.error("--goose-crypto requires --imports --link-each --portable")
    if args.imports:
        import provider_imports
        print("compiler host mode", "bundled" if args.bundled_host else "default")
        provider_imports.report()
    flags = dict(portable=args.portable, bundled=args.bundled_host, audit=args.imports, link_each=args.link_each)
    subprocess.run([sys.executable, ROOT/"tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT/"scripts/prepare.py"], check=True)
    blocked = False
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        stage = work/"upstream"
        stage.mkdir()
        inputs(stage, args.source)
        if args.goose_crypto:
            import provider099
            programs = provider099.stage(work/"successor", args.goose_crypto)
        for opt in ("-O0", "-O2"):
            host = work/opt
            host.mkdir()
            tools = [("standalone", "wtime-aot"), ("DD", linker(host, opt, probe=True))]
            for shipped, path in [(True, BUILD), (False, stage)]:
                blocked |= probe(path, GOOSEW, tools, opt, shipped=shipped, **flags)
            if args.goose_crypto:
                blocked |= provider099.probe(programs, GOOSEW, tools, opt, args.bundled_host, link)
            if args.extra:
                pairs = [(args.extra/f"goose-to-wasm-{version}-linux-x64/bin/goosew", pin)
                         for version, pin in EXTRA.items()]
                (path, (version, compiler_sha, aot_sha)), = [pair for pair in pairs if pair[0].is_file()]
                compiler = check(path, compiler_sha)
                aot = check(args.extra/"wtime-aot", aot_sha)
                for shipped, path in [(True, BUILD), (False, stage)]:
                    blocked |= probe(path, compiler, [("extra-"+version, aot)], opt, shipped=shipped, **flags)
                if args.goose_crypto:
                    blocked |= provider099.probe(programs, compiler, [("extra-"+version, aot)],
                                                 opt, args.bundled_host, link)
    return 77 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
