"""Reject accidental compiler substitutions in the primary Linux x64 path."""
import hashlib
from pathlib import Path
import shutil

for tool, digest in {
    "goosew": "4042c87c47b12e7bc38fc22706d8d2deba86d42dadbbac4f9abc5601069b0eaa",
    "wtime-aot": "1e6ac0618291df08b2aea598b66fed90938ed16aafa32809ecf41c3b90c2db5c",
}.items():
    path = shutil.which(tool)
    if not path or hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"missing or unexpected {tool}, see scripts/toolchain.sh and README.md")
