"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "4042c87c47b12e7bc38fc22706d8d2deba86d42dadbbac4f9abc5601069b0eaa",
    "wtime-aot": "3155cbf7f19d5b098cfbf6f62a8669c89e44e634bf7e99e5a38ab6d2249d92c2",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
