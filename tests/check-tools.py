"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "44e0a48ebb3d7b289eddf16eaeb57801012119ae96399716d53d74c8b66e394b",
    "wtime-aot": "3155cbf7f19d5b098cfbf6f62a8669c89e44e634bf7e99e5a38ab6d2249d92c2",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
