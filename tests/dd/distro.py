"""Offline compatibility probe for one pinned public Debian package set."""
import argparse
import hashlib
from pathlib import Path
import ssl
import subprocess
import tempfile
import time

from native import build

PACKAGE = "20250419+deb13u1"
DIGEST = "e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], required=True)
    profile = parser.parse_args().profile
    # Deliberately ignore /etc, local overrides and the active trust database.
    version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}",
                                       "ca-certificates"], text=True)
    files = sorted(Path("/usr/share/ca-certificates/mozilla").glob("*.crt"))
    parts = [p.read_bytes() for p in files]
    pem = b"".join(parts)
    if version != PACKAGE or len(parts) != 148 or hashlib.sha256(pem).hexdigest() != DIGEST:
        print(f"NOT RUN requires Debian ca-certificates={PACKAGE} and pinned set, found {version}")
        return 78
    certificates = [ssl.PEM_cert_to_DER_cert(p.decode("ascii")) for p in parts]
    # Independent OpenSSL time classification. Unexpected failures or
    # acceptance of an expired certificate must fail the comparison.
    expired = []
    for path, data in zip(files, parts):
        expiry = subprocess.check_output(["openssl", "x509", "-noout", "-enddate"],
                                         input=data).decode("ascii").strip()
        if ssl.cert_time_to_seconds(expiry.removeprefix("notAfter=")) < time.time():
            expired.append(path.name)
    binary = build(profile, "roots")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)

        def probe(source, expected):
            (directory / "ca-certificates.crt").write_bytes(source)
            result = subprocess.run([binary, "--allow-files", directory, "--", directory],
                                    capture_output=True, check=True, timeout=10)
            if result.stderr == b"rejected\n" and not result.stdout:
                return False
            if result.stderr or result.stdout != expected:
                raise RuntimeError("unexpected error or incomplete CA set")
            return True

        if probe(pem, b"".join(certificates)):
            if expired:
                raise RuntimeError(f"unexpected acceptance of expired roots {expired}")
            print(f"ok {profile} packaged CA import, all {len(parts)} DER entries in order")
            return 0
        # Diagnose the boundary in separate processes. Never construct a
        # filtered replacement bundle or use the result for a connection.
        failures = [p.name for p, data, der in zip(files, parts, certificates)
                    if not probe(data, der)]
        if not failures or failures != expired:
            raise RuntimeError(f"unexpected package result, rejected {failures}, expired {expired}")
        print(f"BLOCKED {profile} packaged set rejected as a whole, expired roots", failures)
        return 77


if __name__ == "__main__":
    raise SystemExit(main())
