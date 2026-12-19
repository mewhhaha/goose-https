"""Audit function types in the pinned direct AES-GCM probes, without executing any helpers."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys

# Reuse the pinned bounded Wasm readers, without changing the SQL ABI catalog.
integration = Path(__file__).resolve().parents[2]/"vendor/server/linux/integration"
if sha256((integration/"sql_abi.py").read_bytes()).hexdigest() != (
        "bc5818d6a45d8f5c480663afcb3b446931456e418e065d09ce6828fb7e3f54b4"):
    raise ValueError("review the shared Wasm readers")
sys.path.insert(0, str(integration))
from sql_abi import vector, unsigned

I64 = b"\x7e"
I32 = b"\x7f"
FEATURE = "gslc_cpu_crypto"
BULK = "gslc_gcm_blocks"
PROVIDER = {
    FEATURE: (b"", I32),
    BULK: (I64*8, I64),
    "gslc_add_carry": (I64*4, I64),
    "gslc_aes_enc": (I64*2, b""),
    "gslc_aes_enc_last": (I64*2, b""),
    "gslc_aes_imc": (I64, b""),
    "gslc_clmul": (I64*3, I64),
    "gslc_load_block": (I64*2, b""),
    "gslc_store_block": (I64*2, b""),
    "gslc_xor_block": (I64*2, b""),
}


# Single operations use only public API names. The printed outputs keep the
# import reachable under -O2. These synthetic modules are never executed.
ISOLATED = {
    "gslc_add_carry": "let a, b = cpu::add_carry(1, 2, 0); print(a); print(b);",
    "gslc_aes_enc": "let r = cpu::aes_enc(x, y); print(r[0]);",
    "gslc_aes_enc_last": "let r = cpu::aes_enc_last(x, y); print(r[0]);",
    "gslc_aes_imc": "let r = cpu::aes_inv_mix_columns(x); print(r[0]);",
    "gslc_clmul": "let a, b = cpu::clmul(1, 2); print(a); print(b);",
    "gslc_load_block": "let r = cpu::load_block(data, 0); print(r[0]);",
    "gslc_store_block": "cpu::store_block(data, 0, x); print(data[0]);",
    "gslc_xor_block": "let r = cpu::xor_block(x, y); print(r[0]);",
}


def isolate(stage):
    if set(ISOLATED) != set(PROVIDER) - {FEATURE, BULK}:
        raise ValueError("review single-import probes")
    for key, call in ISOLATED.items():
        (stage/(key + ".goose")).write_text(f"""import cpu;
import std;
fn main() {{
    var x: u64[2] = [0; 2];
    var y: u64[2] = [0; 2];
    var data: u8[16] = [0; 16];
    {call}
}}
""")
    return tuple(ISOLATED)


def read(module):
    """Only accept the compiler's type and import section shape."""
    if module.read(8) != b"\0asm\x01\0\0\0":
        raise ValueError("not a direct Wasm module")
    types = []
    while tag := module.read(1):
        section = BytesIO(vector(module))
        if tag == b"\0":
            continue
        if tag == b"\1" and not types:
            for _ in range(unsigned(section)):
                if section.read(1) != b"\x60":
                    raise ValueError("unexpected type in provider")
                types.append((vector(section), vector(section)))
            if section.read():
                raise ValueError("unexpected type data")
        elif tag == b"\2" and types:
            result = {}
            for _ in range(unsigned(section)):
                namespace, name = vector(section), vector(section).decode()
                if section.read(1) != b"\0":
                    raise ValueError("unexpected non-function import")
                index = unsigned(section)
                if index >= len(types):
                    raise ValueError("invalid signature index")
                if name.startswith("gslc_"):
                    if namespace != b"env" or name in result:
                        raise ValueError("unexpected provider namespace or duplicate name")
                    result[name] = types[index]
            if section.read():
                raise ValueError("unexpected import data")
            return result
        else:
            raise ValueError("unexpected section before provider imports")
    raise ValueError("missing import section")


def check(module, case, shipped):
    with module.open("rb") as src:
        actual = read(src)
    if shipped:
        expected = {}
    elif case in ("provider", "portable"):
        expected = PROVIDER
    elif case in ISOLATED:
        expected = {case: PROVIDER[case]}
    elif case in ("feature", "bulk"):
        key = FEATURE if case == "feature" else BULK
        expected = {key: PROVIDER[key]}
    else:
        raise ValueError("unknown probe")
    if actual != expected:
        raise ValueError(f"review reachable provider imports in {case}: {actual!r}")
    return len(actual)


def report():
    def types(values):
        return ",".join({126: "i64", 127: "i32"}[v] for v in values)
    for name, (params, results) in sorted(PROVIDER.items()):
        print(f"env.{name} ({types(params)}) -> ({types(results)})")
