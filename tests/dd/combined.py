"""Require exact shared DD inputs before executing the staged contract."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
VENDOR = HERE.parents[1]/"vendor"
# The module snapshots and runner advance separately from the server fixtures.
SNAPSHOTS = {
    "goose-linux": "c6348487bc70e2c8dc7ffdc90ca4d861c0dffa72",
    "goose-linux/runner": "989f6eb8f2ebcbb8736743f0cf3cab30ea8f9e62",
    "goose-codecs": "e1e6653517586762a67f75b51383b2709b2069cd",
}
PINS = {
    "linux": "cf2ab243fb5e868f842b7fd3a2e5df9bac649342",
    "codecs": "94380025eb5b06cc889c7b591f65e02a17e7cf02",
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
                rev = SNAPSHOTS[directory] if owner else PINS[repo]
                data = subprocess.check_output(["git", "-C", sources[repo], "cat-file", "blob",
                                                rev+":"+filename])
                assert data == path.read_bytes(), (repo, filename)
        folder = base/prefix if not owner or not prefix else base/owner
        files = {p for p in folder.rglob("*") if p.is_file()} - {base/"README.md", base/"SHA256SUMS"}
        assert seen and files == seen, (directory, files ^ seen)
    print("matched private Git blobs" if sources else "vendored manifests only", PINS, SNAPSHOTS, flush=True)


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
    run_guests(args.profile)


def run_guests(profile):
    # A slow interpreted start can expire its own grant. Keep that failure
    # fatal, but exercise the independent native path with a fresh fixture.
    failures = []
    for guest, mode in (("interpreted", []), ("native", ["--native-guest"])):
        mixed = ["--mixed-rounds", "1"]
        if mode:
            mixed.append("--trace-mixed")
        for program, options in (("isolation", []), ("lifecycle", mixed)):
            label = f"{profile} {guest} {program}"
            try:
                subprocess.run([sys.executable, "-uB", HERE/(program+".py"), "--profile", profile,
                                *mode, *options], check=True, timeout=300)
            except subprocess.CalledProcessError as e:
                if e.returncode < 0:
                    raise
                print("FAIL", label, "exit", e.returncode, flush=True)
                failures.append(label)
                if program == "isolation":
                    print("NOT RUN", profile, guest, "lifecycle after failed isolation", flush=True)
                break
            print("PASS", label, flush=True)
    if failures:
        raise SystemExit("Failed staged checks — " + ", ".join(failures))
    print("Combined staged gate passed. Stock admin, public timing, live SQL and production review NOT RUN.")


if __name__ == "__main__":
    main()
