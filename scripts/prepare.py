"""Stage pinned Goose sources as sibling modules for goosew."""
from io import BytesIO
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
# SorinS v0.9.1. Later bigmongoose versions can require native CPU helpers.
PINS = {
    "goose-tls": "d8814f553b89cf6db81b6b59a4d18f85b7f87738",
    "bigmongoose": "2ce0e03cbd2322657769d9fa361d95b899f60367",
    "x509goose": "d083b0ec3f1db61bf7b382dbfee2677d1a4ba27a",
    "asn1goose": "584f81321586609f61bb35477d9b058d21670021",
    "entropygoose": "9becfd6848f12534d5e02706ab654158f17c60fa",
}


def snapshot(name, sha):
    cache = BUILD / "deps" / name
    cache.mkdir(parents=True, exist_ok=True)
    git = ["git", "-C", cache]
    if not (cache / "HEAD").exists():
        subprocess.run([*git, "init", "-q", "--bare"], check=True)
    if subprocess.run([*git, "cat-file", "-e", sha], stderr=subprocess.DEVNULL).returncode:
        url = f"https://github.com/SorinS/{name}.git"
        subprocess.run([*git, "fetch", "-q", "--no-tags", "--depth=1", url, sha], check=True)
    data = subprocess.check_output([*git, "archive", sha, ":(top,glob)*.goose"])
    with tarfile.open(fileobj=BytesIO(data)) as archive:
        for entry in archive:
            if not entry.isfile() or not re.fullmatch(r"[a-z0-9_]+\.goose", entry.name):
                raise ValueError(entry.name)
            yield entry.name, archive.extractfile(entry).read().decode()


def prepare():
    files = {path.name: path.read_text() for path in (ROOT / "src").glob("*.goose")}
    for name, sha in PINS.items():
        for filename, source in snapshot(name, sha):
            if filename in files:
                raise ValueError(f"duplicate module {filename}")
            # Only change import paths. Namespace-qualified calls stay intact.
            source = re.sub(r'^import (\w+) from "SorinS/[^"]+";', r'import \1;', source, flags=re.M)
            source = re.sub(r'^import (?:bignum|tls|x509)\.', 'import ', source, flags=re.M)
            files[filename] = source
    for filename, source in files.items():
        (BUILD / filename).write_text(source)
    # The direct host requires goose.reserve for growable byte arguments.
    # Avoid nested owned arrays, including unreachable system PEM lookup.
    # Reuse public bytes within one hybrid ClientHello. Keep the verification
    # patch separate so the benchmark can compare the upstream share builder.
    for patch in ("explicit-roots.patch", "share-public.patch", "x25519-return.patch",
                  "verification-inputs.patch", "gcm-tag-size.patch", "gcm-hw.patch", "tls-fast.patch"):
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i",
                        ROOT / "scripts" / patch], cwd=BUILD, check=True)


if __name__ == "__main__":
    prepare()
