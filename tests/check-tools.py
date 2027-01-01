"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "7f6d012ff862f22c750a4683645e6c8e57fd88b55a42dedf0bfd5d110be33fa4",
    "wtime-aot": "6c968c3150dc7c48d3ad692ddf937f86ef3f10da6dc699c9b8b80a29d9d9f8c8",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
