"""Offline cross-check for the public RFC 8446 §5 inputs in crypto.goose.

Run with cryptography==50.0.0. No production key or network access.
"""
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def expand(label, size):
    name = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes([len(name)]) + name + b"\0"
    return HKDFExpand(hashes.SHA384(), size, info).derive(bytes(range(48)))


if __name__ == "__main__":
    source = Path(__file__).with_name("crypto.goose").read_text()
    aes = AESGCM(expand(b"key", 32))
    iv = int.from_bytes(expand(b"iv", 12), "big")
    for seq, payload in enumerate((b"record\0one\x17\0\0", b"second\x17")):
        header = b"\x17\x03\x03" + (len(payload) + 16).to_bytes(2, "big")
        nonce = (iv ^ seq).to_bytes(12, "big")
        record = header + aes.encrypt(nonce, payload, header)
        print(seq, record.hex())
        if source.count(f'decode("{record.hex()}")') != 1:
            raise ValueError(f"mismatched TLS vector {seq}")
