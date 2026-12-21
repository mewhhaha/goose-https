"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "44e0a48ebb3d7b289eddf16eaeb57801012119ae96399716d53d74c8b66e394b",
    "wtime-aot": "68ee9e5e3c55ff2e6e926ed3c10071199042f95362f6cd7c87a6791b1abd4ba5",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
