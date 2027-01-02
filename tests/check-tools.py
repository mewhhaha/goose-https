"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "46e9bfb1b8699ac72d66adc3ee6e76f37a8c3eeb6265213c0a1c969a1f46f5d1",
    "wtime-aot": "01cd465f896350a71a0c5c5b2fa2ee850a28995f9fbd3bcea050f37c84e1b941",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
