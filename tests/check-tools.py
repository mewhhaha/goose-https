"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "4c1241c27266df08f5ac19582289dd9282bd888ef403929aba4a755450d14a9b",
    "wtime-aot": "01cd465f896350a71a0c5c5b2fa2ee850a28995f9fbd3bcea050f37c84e1b941",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
