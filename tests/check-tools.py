"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "7ad8d503c3e6fd70c788a64e3b50a2d72db1e18545717cb2f965b6da251653e3",
    "wtime-aot": "717322b5263079a99b70220665b1c3c9ab478a17f5be992c0f1e738521657932",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
