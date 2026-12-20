"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "58355753c6495a1f665a7d21962494d2a4be370b90694549dd3ca0068cd74690",
    "wtime-aot": "64f603542420effd8f6cb0c7662f222f5d6f43ad0f2180dff596b1330d8a3630",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
