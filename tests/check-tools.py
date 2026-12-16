"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "66171fa0ae80622af3e81008696a2747eb6e799a01b44923ce90a78ca0dd19e2",
    "wtime-aot": "9a9cd3778957b32ac3ed0b019ffe5a49225e64f59cd6dd7902f2beaa2c568f1d",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
