"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "44e0a48ebb3d7b289eddf16eaeb57801012119ae96399716d53d74c8b66e394b",
    "wtime-aot": "df5da975f0365e5cfbee6cd83a837fa93ae619b1257eec8e24fe1b745fdeb927",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
