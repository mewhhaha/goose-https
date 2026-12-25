"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "77fde0eaa1489dc8836911b01f8a99d7ca9fc10495f90373e7f4193e2f42132a",
    "wtime-aot": "437de5d4bf5e242f4867be7e60ce6a4811c981e239966383329a0a7679400610",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
