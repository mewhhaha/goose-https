"""Require exact shared DD inputs before executing the staged contract."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
VENDOR = HERE.parents[1]/"vendor"
PINS = {
    "linux": "1acbd1db05886fb5d5b6b547ab566472a1eb4979",
    "codecs": "a832c8e352574f3d2418c3777bbad6c557450830",
    "sqlite": "dbe93e56f897e47c2c8084ce982a833032fb070b",
}


def check(sources):
    for directory, prefix, owner in [
        ("server", "", None), ("goose-linux", "src", "linux"),
        ("goose-linux/runner", "", "linux"), ("goose-codecs", "src", "codecs"),
    ]:
        base = VENDOR/directory
        seen = set()
        for line in (base/"SHA256SUMS").read_text().splitlines():
            digest, name = line.split()
            path = base/name
            assert path.resolve().is_relative_to(base) and path not in seen
            assert sha256(path.read_bytes()).hexdigest() == digest, path
            seen.add(path)
            if sources:
                if owner:
                    repo, filename = owner, str(Path(prefix)/name)
                else:
                    repo, filename = name.split("/", 1)
                data = subprocess.check_output(["git", "-C", sources[repo], "cat-file", "blob",
                                                PINS[repo]+":"+filename])
                assert data == path.read_bytes(), (repo, filename)
        folder = base/prefix if not owner or not prefix else base/owner
        files = {p for p in folder.rglob("*") if p.is_file()} - {base/"README.md", base/"SHA256SUMS"}
        assert seen and files == seen, (directory, files ^ seen)
    print("matched private Git blobs" if sources else "vendored manifests only", PINS, flush=True)


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--sources", type=Path, nargs=3, metavar=("LINUX", "CODECS", "SQLITE"))
    inputs.add_argument("--vendored", action="store_true")
    parser.add_argument("--profile", choices=("fast", "release"), required=True)
    args = parser.parse_args()
    check(dict(zip(PINS, args.sources, strict=True)) if args.sources else None)
    subprocess.run([sys.executable, HERE.parent/"check-tools.py"], check=True)
    for mode in ([], ["--native-guest"]):
        mixed = ["--mixed-rounds", "1"]
        if mode:
            mixed.append("--trace-mixed")
        for program, options in (("isolation", []), ("lifecycle", mixed)):
            subprocess.run([sys.executable, "-uB", HERE/(program+".py"), "--profile", args.profile,
                            *mode, *options], check=True, timeout=300)
    print("Combined staged gate passed. Stock admin, public timing, live SQL and production review NOT RUN.")


if __name__ == "__main__":
    main()
