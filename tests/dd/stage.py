"""Fetch only the pinned DD sources used by the comparison. Never edit DD."""
from hashlib import sha256
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
DD = ROOT / "build/dd"
REV = "ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae"
FILES = {
    "src/dd_outbound.goose": "9b8f3844568cb894bc454625933594b6da42987c771d81ed82cea41502425e23",
    "src/platform/http.goose": "02ee1482dbdf681a0bcabd410c34bf98c923a284b3609b8a5f6782bd554be742",
    "src/platform/ascii.goose": "f4f787dc75feb8b36ef5ca7b1a4be38a587ae1f052154277b69bd09c67326e80",
    "host/native/curl.c": "8cdb5897e962472bb74201f785cb7e7b21efaf32beddb3b9ad49ab1baac0e078",
    "host/native/bytes.h": "549f9936fd5e9cff3f3dfa0891244abf1f7a9006600cb2b2050378ca98d4d2d9",
}


def fetch():
    DD.mkdir(parents=True, exist_ok=True)
    for name, digest in FILES.items():
        dest = DD / Path(name).name
        if not dest.exists():
            data = subprocess.check_output([
                "curl", "-q", "--fail", "--silent", "--show-error", "--retry", "3",
                f"https://raw.githubusercontent.com/mewhhaha/dd/{REV}/{name}"])
            if sha256(data).hexdigest() != digest:
                raise ValueError(f"wrong DD source {name}")
            dest.write_bytes(data)
        if sha256(dest.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected cached DD source {name}")


if __name__ == "__main__":
    fetch()
