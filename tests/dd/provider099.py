"""Direct full-vector and isolated link checks for SorinS/goose-crypto v0.9.9."""
from hashlib import sha256
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from accelerator import BLOCKS, PROGRAM
from native import BUILD
from provider_imports import BULK, FEATURE, ISOLATED, I32, I64, PROVIDER, read
from verify_provider import cases, independent

REV = "eb6a658ddb13c8a3a28a79acb8e41d7ff84e5897"
FILES = {
    "bignum.goose": "162ccdf8ef890bf44fb83268a1c9024b27007c6016f9d15b72a86e836bf4d26d",
    "bignum/aes.goose": "1abdffe7c421c6e3c48a427669d2f5d097a80cc771b3c2ba89341e24dc3d1984",
    "bignum/blake2.goose": "0357a97ce1f730b80aa7d499080a66b3a2a52380ef6251198f78d2570eafe8e0",
    "bignum/cpu.goose": "0dce7043a06d25f7cac1b9c4d84fe20ad7f0b8710bf73add3fc1c77f047dd7ec",
    "bignum/ct.goose": "a3548a76885f9d874a9906f204e4d5696b0386401597e3c360ea9048bf472445",
    "bignum/ec.goose": "fecd6924a702b8ec7f007dd45d0e225b315df9d11105caaafe8f0831fb2cf834",
    "bignum/gcm.goose": "92ada0f708ce0fcd82e23e4e305b6fe4c4ad5a8f0fcd635b1daf5928ab219c1d",
    "bignum/hmac.goose": "b297ffba1dd048a8522821c238da40cda1596ae64ee4b18f574bef83a2890676",
    "bignum/md5.goose": "1daab214f2b164e06b2b9b2db3440679b6e5852fb73ff11412373d9399c58109",
    "bignum/mont.goose": "07eab7269431b375180187f79bee629df8be742b99b882d17e0bb7419c70b219",
    "bignum/p256_table.goose": "c2eafc5e0a088ccb01dc78651afe50e2f11952d37ba0425cae3a35c425392464",
    "bignum/sha1.goose": "b1253045e0e350d4fb630a56eee099ffd50bc6fef7f396e232964f90fc66f1a5",
    "bignum/sha256.goose": "ebdae024562adf9feaa85c41d79161febfbd76136d29ad1f472ff44326fb0831",
    "bignum/sha3.goose": "6553330425a15a20637cee9315ff7702c306a75db01c747aaf110f9609cfe5d8",
    "bignum/sha512.goose": "bfaefe7d2991454bbcfc26a8d5514b28b7b67e50096cc5f54640de24005709c1",
}
BARRIER = "gslc_barrier32"
GCM = PROVIDER | {
    BARRIER: (I32, I32),
    "gslc_aes_modes": (b"", I64),
    "gslc_aes_ctr_mode": (I64*6, I64),
}
P256 = {
    BARRIER: (I32, I32),
    "gslc_mul_wide": (I64*3, I64),
    "gslc_add_carry": PROVIDER["gslc_add_carry"],
    "gslc_sub_borrow": (I64*4, I64),
}


def stage(directory, source):
    # Copy only the pinned file list. Neither the C helper nor a build
    # script is present. Keep the upstream names and every line intact.
    (directory/"bignum").mkdir(parents=True)
    for name, digest in FILES.items():
        data = (source/name).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"unrecognized goose-crypto source {name}")
        (directory/name).write_bytes(data)
    print("SOURCE goose-crypto", REV, len(FILES))
    raw, decisions = bytearray(), bytearray()
    for key, digest, sig, ok in cases():
        if independent(key, digest, sig) != ok:
            raise ValueError("independent P-256 verdict differs from fixture")
        raw += bytes([2, len(key), len(digest), len(sig)]) + key + digest + sig
        decisions.append(ok)
    if decisions.count(1) != 13 or decisions.count(0) != 49:
        raise ValueError("review P-256 vectors")
    expected = AESGCM(bytes(range(32))).encrypt(bytes(range(32, 44)),
        bytes(range(256))*64 + b"\x17", bytes.fromhex("1703034011"))
    aes = Path(__file__).with_name("provider.goose").read_text().replace("import gcm;", "import bignum.gcm;")
    marker = "    let g = bignum::gcm_init(key);"
    if aes.count(marker) != 1:
        raise ValueError("review the GCM fixture")
    portable = aes.replace(marker, "    bignum::aes_soft_only = true;\n"+marker)
    p256 = Path(__file__).with_suffix(".goose").read_text()
    if p256.count("import bignum.ec;") != 1:
        raise ValueError("review the P-256 fixture")
    # Also execute the exact public vector driver against the selected
    # provider. Change only the module path for its flat source layout.
    current = BUILD/"current_public.goose"
    current.write_text(p256.replace("import bignum.ec;", "import ec;"))
    public_inputs = bytes(raw) + bytes(4)
    public_outputs = bytes(decisions)
    entries = {
        "gcm_vector": (aes, GCM, FEATURE, b"", expected),
        "portable_vector": (portable, GCM, FEATURE, b"", expected),
        "public_vector": (p256, P256, BARRIER, public_inputs, public_outputs),
    }
    # Link only. Do not execute isolated operations or invent a capability.
    single = ISOLATED | {
        BARRIER: "print(bignum::ct_barrier_u32(1));",
        "gslc_mul_wide": "let a, b = cpu::mul_wide(1, 2); print(a); print(b);",
        "gslc_sub_borrow": "let a, b = cpu::sub_borrow(1, 2, 0); print(a); print(b);",
        "gslc_aes_modes": "print(cpu::aes_modes());",
        "gslc_aes_ctr_mode": """var rk: u64[2][15] = [[0;2];15];
    var cb: u8[16] = [0;16];
    print(cpu::aes_ctr_mode(rk,14,cb,data,true));""",
    }
    programs = {FEATURE: PROGRAM, BULK: BLOCKS}
    for key, call in single.items():
        programs[key] = f"""import std;
import cpu;
import bignum.ct;
fn main() {{
    var x: u64[2] = [0;2];
    var y: u64[2] = [0;2];
    var data: u8[16] = [0;16];
    {call}
}}
"""
    types = GCM | P256
    if programs.keys() != types.keys():
        raise ValueError("review isolated import inventory")
    for key, text in programs.items():
        entries[key] = (text.replace("import cpu;", "import bignum.cpu;"), {key: types[key]}, key, None, None)
    tests = [(current, {}, None, public_inputs, public_outputs)]
    for case, (text, imports, symbol, inputs, outputs) in entries.items():
        path = directory/(case+".goose")
        path.write_text(text)
        tests.append((path, imports, symbol, inputs, outputs))
    return directory, tests


def probe(programs, compiler, tools, opt, bundled, link):
    directory, tests = programs
    blocked = False
    for path, imports, symbol, inputs, outputs in tests:
        module = directory/(path.stem+".wasm")
        subprocess.run([compiler, path, "--target", "wasm-direct", "--wasm-memory64",
                        "--wasm-max-pages", "65535", "--no-daemon",
                        *(["--wasm-bundled-host"] if bundled else []), opt, "-o", module], check=True)
        with module.open("rb") as stream:
            actual = read(stream)
        if actual != imports:
            raise ValueError(f"review reachable imports in {path.stem}: {actual!r}")
        version = "0.9.9" if symbol else "0.9.1"
        print("IMPORTS", opt, tools[0][0], version, path.stem, len(actual))
        for name, tool in tools:
            label = f"{opt} {name} {version} {path.stem}"
            binary = directory/(name+"-"+path.stem)
            if not link(tool, module, opt, binary, label, symbol):
                blocked = True
            elif inputs is None:
                print("LINK ONLY", label)
            elif subprocess.check_output([binary], input=inputs, timeout=30) != outputs:
                raise ValueError(label+" vector mismatch")
            else:
                print("PASS", label, "full vector")
    return blocked
