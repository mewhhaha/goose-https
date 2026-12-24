"""Diagnostic costs on public inputs. Only the complete DD comparison scores."""
import argparse
from hashlib import sha256
from itertools import permutations
import os
import re
from pathlib import Path
import shutil
from statistics import median
import struct
import subprocess
import sys
import tempfile
from time import monotonic_ns

from cryptography import __version__
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from native import BUILD, GOOSEW, ROOT
from verify_provider import cases, stage

# The same RFC 6979 public point, SHA-256 digest and DER signature on both
# sides. Each verification parses its input point and signature anew.
PK, DIGEST, RAW, _ = next(cases())
DER = utils.encode_dss_signature(int.from_bytes(RAW[:32], "big"), int.from_bytes(RAW[32:], "big"))
SIG = PK + DIGEST + DER
CURVE = ec.SECP256R1()
ALGORITHM = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
# Same fixed AES-GCM known-answer input as provider.py. Encrypt once, then
# open that public ciphertext repeatedly without invoking a TLS connection.
AEAD = AESGCM(bytes(range(32)))
NONCE = bytes(range(32, 44))
AAD = bytes.fromhex("1703034011")
PLAIN = bytes(range(256))*64 + b"\x17"
WIRE = AEAD.encrypt(NONCE, PLAIN, AAD)


def check_stock():
    # Both Debian's OpenSSL 3.5.7 and the independent cryptography 50
    # wheel agreed on these public input bytes.
    if (sha256(SIG).hexdigest() != "1c2ab4c49b6b4886c4639cde292ecb160f343d62b97a1bdfef811055e43ded06" or
            sha256(WIRE).hexdigest() != "571f391cbdd42ad3a790a190a950dc6621b4595ef0ad049c08936db642d9b2a5"):
        raise ValueError("review the fixed public vectors")
    for pos in (8192, 16385):
        bad = bytearray(WIRE)
        bad[pos] ^= 1
        try:
            AEAD.decrypt(NONCE, bytes(bad), AAD)
        except InvalidTag:
            continue
        raise AssertionError("stock accepted a changed record")
    for data, sig in [(DIGEST, DER[:-1]), (bytes([DIGEST[0] ^ 1])+DIGEST[1:], DER)]:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(CURVE, PK).verify(sig, data, ALGORITHM)
        except InvalidSignature:
            continue
        raise AssertionError("stock accepted a changed signature input")


def stock(record):
    samples = []
    for _ in range(25):
        if record:
            start = monotonic_ns()
            plain = AEAD.decrypt(NONCE, WIRE, AAD)
            elapsed = monotonic_ns() - start
            if plain != PLAIN:
                raise AssertionError("stock decryption mismatch")
        else:
            start = monotonic_ns()
            key = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, PK)
            key.verify(DER, DIGEST, ALGORITHM)
            elapsed = monotonic_ns() - start
        samples.append(elapsed)
    return samples


def schedule(record):
    names = ("stock", "goose") if record else ("stock", "goose", "public095")
    orders = list(permutations(names))
    for index in range(6):
        for label in orders[index % len(orders)]:
            yield index + 1, label


def run(binary, record):
    for number, label in schedule(record):
        if label == "stock":
            samples = stock(record)
        else:
            mode = 0 if record else (2 if label == "public095" else 1)
            data = bytes([mode]) + (WIRE if record else SIG)
            out = subprocess.check_output([binary], input=data, timeout=30)
            samples = struct.unpack("<25Q", out)
        if min(samples) <= 0:
            raise AssertionError("invalid clock")
        warm = sorted(samples[1:])
        print("record" if record else "verify", number, label, f"n={len(warm)}",
              f"first_ns={samples[0]}", f"p50_ns={median(warm):.1f}", f"p95_ns={warm[22]}", flush=True)


def report(path):
    lines = path.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("diagnostic "))
    header, *measurements = lines[start:]
    if not re.fullmatch(r"diagnostic (release|fast) [0-9a-f]{64} cryptography 43\.0\.0 OpenSSL 3\.5\.7 9 Jun 2026", header):
        raise ValueError("unexpected provider or tool identity")
    rows = iter(measurements)
    print(header, "median of round p50 / p95 in us")
    for record, kind in [(False, "verify"), (True, "record")]:
        results = {}
        for number, label in schedule(record):
            entry = next(rows, "")
            match = re.fullmatch(
                rf"{kind} {number} {label} n=24 first_ns=([1-9][0-9]*) p50_ns=([0-9]+\.[05]) p95_ns=([1-9][0-9]*)",
                entry)
            if not match or not 0 < float(match[2]) <= int(match[3]):
                raise ValueError(f"invalid {kind} input for {number} {label}")
            results.setdefault(label, []).append((float(match[2]), int(match[3])))
        for label, pairs in results.items():
            print(kind, label, *(f"{median(col)/1000:.3f}" for col in zip(*pairs, strict=True)))
    if list(rows):
        raise ValueError("extra samples")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--profile", choices=["fast", "release"])
    mode.add_argument("--report", metavar="LOG", nargs="+", type=Path)
    options = parser.parse_args()
    if options.report:
        for path in options.report:
            report(path)
        return
    if __version__ != "43.0.0" or backend.openssl_version_text() != "OpenSSL 3.5.7 9 Jun 2026":
        parser.error("use the pinned Debian Python cryptography and OpenSSL packages")
    if not __debug__ or len(os.sched_getaffinity(0)) != 1:
        parser.error("use assertions and taskset with one CPU")
    subprocess.run([sys.executable, ROOT/"tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT/"scripts/prepare.py"], check=True)
    stage(BUILD)
    check_stock()
    source = BUILD/"provider_cost.goose"
    shutil.copyfile(Path(__file__).with_suffix(".goose"), source)
    opt = "-O0" if options.profile == "fast" else "-O2"
    flags = ["--baseline"] if opt == "-O0" else []
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        module, binary = Path(tmp)/"work.wasm", Path(tmp)/"worker"
        subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                        "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages", "65535", opt, "-o", module], check=True)
        subprocess.run(["wtime-aot", module, "--backend", "x64", "--guard-pages",
                        *flags, "-o", binary], check=True)
        print("diagnostic", options.profile, sha256(binary.read_bytes()).hexdigest(),
              "cryptography", __version__, backend.openssl_version_text(), flush=True)
        run(binary, False)
        run(binary, True)


if __name__ == "__main__":
    main()
