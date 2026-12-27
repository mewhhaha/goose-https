"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "50e39f6b4c0b95c50d5cfd063e0d4e21ae8f7902f11cb0a3a6476aba235662de",
    "wtime-aot": "717322b5263079a99b70220665b1c3c9ab478a17f5be992c0f1e738521657932",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
