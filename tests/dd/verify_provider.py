"""Public-only P-256 provider qualification. Never select a CPU feature."""
import argparse
from hashlib import sha256
from itertools import product
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from accelerator import REV, SHA
from native import BUILD, GOOSEW, ROOT, linker

sys.path.insert(0, str(ROOT / "scripts"))
from prepare import snapshot

# v0.9.5 source closure. The compiler drops signing, HMAC and entropy when
# only the public verification entry point is called. No native shim is linked.
MODULES = {
    "cpu": SHA,
    "ec": "8cdfdb1567ff96b869fc46d2751492c3e53bc3135de3d95dff41d312456e4d0b",
    "p256_table": "c2eafc5e0a088ccb01dc78651afe50e2f11952d37ba0425cae3a35c425392464",
    "ct": "5b1e7daddf7b86c1580cfd9ae5cb7ebcfb76d1d07cfb7a8eb02db8242c16f5b9",
    "bignum": "67946538ce169283b79fb74814d9f8e58816797de95c43b56544dc2ec2572d48",
    "mont": "746cef8b6ccbb1dfd12473f8900ef3bd307df2153a8d01c4fde862ddf0add21d",
    "sha1": "3ed44ff0bdd6fd4c63dd0d8650ac9c79bf71bddbb7441ed6a0a067bbc1c0431b",
    "sha256": "f6f733208a7f54781d3d3ff25564b2a50a8e0d318e1e7cad2b2f27897d2d5c6b",
    "sha3": "3586e8b72efb37107aaf946b7545661940c0db6fb1f48780d0a2c52ce1bc5c37",
    "sha512": "4c5f549d0f5ea94f83383ce3b8b289be54966d2ba1c4edd6644c210519621451",
    "md5": "1daab214f2b164e06b2b9b2db3440679b6e5852fb73ff11412373d9399c58109",
    "blake2": "0357a97ce1f730b80aa7d499080a66b3a2a52380ef6251198f78d2570eafe8e0",
    "hmac": "b0b0b5e9da045fb2f00e46e1c609fd3fbcf1de2bcc5e2386cf07fa0ddde1fdf5",
}


def stage(directory):
    sources = dict(snapshot("bigmongoose", REV))
    for name, digest in MODULES.items():
        text = sources[name+".goose"]
        if sha256(text.encode()).hexdigest() != digest:
            raise ValueError(f"unrecognized provider source {name}")
        # Keep the two releases in disjoint namespaces, including their
        # module paths. Do not edit any algorithm, table or CPU feature test.
        text = re.sub(r"^import (\w+);", lambda m: "import pv_"+m[1]+";" if m[1] in MODULES else m[0],
                      text, flags=re.M)
        if name == "cpu":
            # Exactly these three arithmetic ABIs exist in pinned std.goose.
            for op in ("mul_wide", "add_carry", "sub_borrow"):
                symbol = f'"gslc_{op}"'
                if text.count(symbol) != 1:
                    raise ValueError("arithmetic ABI changed")
                text = text.replace(symbol, f'"gs_{op}"')
        else:
            if text.count("namespace bignum;") != 1 or "bignum::" in text:
                raise ValueError(f"check module namespace {name}")
            text = text.replace("namespace bignum;", "namespace publicverify;")
        (directory/f"pv_{name}.goose").write_text(text)


def select(directory):
    """Explicit test worker only. Fail on any unreviewed call-site change."""
    path = directory/"x509.goose"
    if sha256(path.read_bytes()).hexdigest() != "02194269f985aa8bf09c3f8ab6d4ac37c4909442330e4dabd39011fc741524c1":
        raise ValueError("review X.509 dispatch before selecting another verifier")
    stage(directory)
    source = path.read_text()
    default_p256 = """        if key_cert.key_type == KEY_EC_P256 && (digest.len == 32 || digest.len == 48 || digest.len == 64) {
            let raw, okd = bignum::sig_from_der(32, sig);
            if !okd { return ERR_BAD_SIGNATURE; }
            return if p256verify::verify_digest(kb, digest, raw) { OK } else { ERR_BAD_SIGNATURE };
        }
"""
    marker = "        return if bignum::ecdsa_verify_digest(curve, kb, digest, raw) { OK } else { ERR_BAD_SIGNATURE };"
    if (source.count(default_p256) != 1 or source.count("import p256_verify;\n") != 1
            or source.count(marker) != 1 or source.count("import ec;") != 1):
        raise ValueError("missing ECDSA dispatch")
    # Remove the default P-256 fast path completely so --public-verify tests
    # SorinS v0.9.5 exclusively with original strict DER parsing and key checks.
    # An unsuccessful verification is terminal; never retry with another verifier.
    source = source.replace("import p256_verify;\n", "").replace(default_p256, "")
    path.write_text(source.replace("import ec;", "import ec;\nimport pv_ec;").replace(marker, """
        if key_cert.key_type == KEY_EC_P256 && (digest.len == 32 || digest.len == 48 || digest.len == 64) {
            let public_curve = publicverify::p256();
            return if publicverify::ecdsa_verify_digest(public_curve, kb, digest, raw) { OK } else { ERR_BAD_SIGNATURE };
        }
""" + marker))


def words():
    mask = 2**64 - 1
    edges = [0, 1, 2, 2**32-1, 2**32, 2**63-1, 2**63, mask-1, mask]
    yield from product(edges, edges, [0, 1, 2, mask])
    rng = random.Random(20261219)
    for _ in range(256):
        yield tuple(rng.getrandbits(64) for _ in range(3))


def cases():
    # RFC 6979 A.2.5, SHA-256, "sample". Public key and signature only.
    pk = bytes.fromhex("04"
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    raw = bytes.fromhex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
    digest = sha256(b"sample").digest()
    yield pk, digest, raw, True
    for bad in [b"", pk[:-1], pk+b"x", b"\0"+pk[1:], b"\4"+bytes(64), b"\4"+b"\xff"*64]:
        yield bad, digest, raw, False
    for bad in [b"", raw[:-1], raw+b"x", bytes(32)+raw[32:], raw[:32]+bytes(32),
                b"\xff"*32+raw[32:], raw[:32]+b"\xff"*32]:
        yield pk, digest, bad, False
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    for algorithm, length in product((hashes.SHA256(), hashes.SHA384(), hashes.SHA512()),
                                     (0, 1, 64, 513)):
        sk = ec.generate_private_key(ec.SECP256R1())
        key = sk.public_key().public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)
        msg = bytes(i % 251 for i in range(length))
        h = hashes.Hash(algorithm)
        h.update(msg)
        data = h.finalize()
        r, s = utils.decode_dss_signature(sk.sign(msg, ec.ECDSA(algorithm)))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        yield key, data, sig, True
        yield key, bytes([data[0] ^ 1])+data[1:], sig, False
        yield key, data, sig[:-1]+bytes([sig[-1] ^ 1]), False
        yield pk, data, sig, False


def independent(key, digest, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    if len(sig) != 64:
        return False
    alg = {32: hashes.SHA256, 48: hashes.SHA384, 64: hashes.SHA512}[len(digest)]()
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
        pub.verify(der, digest, ec.ECDSA(utils.Prehashed(alg)))
    except (ValueError, InvalidSignature):
        return False
    return True


def vectors():
    inputs, expected = bytearray(), bytearray()
    count = good = bad = 0
    mask = 2**64-1
    for a, b, carry in words():
        plus, minus = a+b+bool(carry), a-b-bool(carry)
        inputs += struct.pack("<IQQQ", 1, a, b, carry)
        expected += struct.pack("<6Q", (a*b) >> 64, a*b & mask, plus & mask,
                                plus >> 64, minus & mask, minus < 0)
        count += 1
    for pk, digest, sig, ok in cases():
        if independent(pk, digest, sig) != ok:
            raise AssertionError("independent P-256 verdict differs from fixture")
        inputs += bytes([2, len(pk), len(digest), len(sig)]) + pk + digest + sig
        expected += bytes([ok, ok])
        good += ok
        bad += not ok
    return inputs+bytes(4), expected, (count, good, bad)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], required=True)
    opt = "-O0" if parser.parse_args().profile == "fast" else "-O2"
    subprocess.run([sys.executable, ROOT/"tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT/"scripts/prepare.py"], check=True)
    stage(BUILD)
    inputs, expected, (wide, good, bad) = vectors()
    source = BUILD/"verify_provider.goose"
    shutil.copyfile(Path(__file__).with_suffix(".goose"), source)
    module = source.with_suffix(".wasm")
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages", "65535", opt, "-o", module], check=True)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        for label, tool in (("standalone", "wtime-aot"), ("DD", linker(work,opt,probe=True))):
            binary = work/label
            mode = ["--baseline"] if opt == "-O0" else []
            subprocess.run([tool, module, "--backend", "x64", "--guard-pages",
                            *mode, "-o", binary], check=True)
            out = subprocess.check_output([binary], input=inputs, timeout=30)
            if out != expected:
                pos = next((i for i, (x, y) in enumerate(zip(out, expected)) if x != y),
                           min(len(out), len(expected)))
                raise AssertionError(f"{label} mismatch at output byte {pos}, length {len(out)}")
            print(f"PASS {opt} {label} wide={wide} valid={good} rejected={bad} 0.9.1/0.9.5")


if __name__ == "__main__":
    main()
