"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "d629b05027b5e4acde2219c5bfdb02c3467cd91bcc5680ca28b7cab1bab941bd",
    "wtime-aot": "68c5f3fdcb01477c87a5e1bacd6bdd59c0909bebd94201a5b20abf205a0f14b5",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
