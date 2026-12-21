"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "44e0a48ebb3d7b289eddf16eaeb57801012119ae96399716d53d74c8b66e394b",
    "wtime-aot": "ecf977d13aae44b215db8c55d09cc59b3eaf76be6db76641a3093b8f3ec16fcc",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
