"""Exact Debian CA import and local DD/libcurl TLS interoperability."""
import argparse
import hashlib
from pathlib import Path
import ssl
import subprocess
import tempfile
import time

import bundle
import rotation
from compare import expected_worker, payload, worker
from native import build
from reference import build_reference, certificates

PACKAGE = "20250419+deb13u1"
DIGEST = "e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7"


def package():
    # Deliberately ignore /etc, local overrides and the active trust database.
    version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}",
                                       "ca-certificates"], text=True)
    files = sorted(Path("/usr/share/ca-certificates/mozilla").glob("*.crt"))
    parts = [p.read_bytes() for p in files]
    pem = b"".join(parts)
    if version != PACKAGE or len(parts) != 148 or hashlib.sha256(pem).hexdigest() != DIGEST:
        raise SystemExit(f"NOT RUN requires Debian ca-certificates={PACKAGE} and pinned set, found {version}")
    return files, parts, pem


def main():
    if not __debug__:
        raise SystemExit("Tests require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["fast", "release"], required=True)
    parser.add_argument("--public-verify", action="store_true", help="evaluate the P-256 0.9.5 public verifier")
    options = parser.parse_args()
    profile = options.profile
    files, parts, pem = package()
    der_entries = [ssl.PEM_cert_to_DER_cert(p.decode("ascii")) for p in parts]
    # OpenSSL independently reports which anchors are already expired.
    expired = []
    for path, data in zip(files, parts):
        expiry = subprocess.check_output(["openssl", "x509", "-noout", "-enddate"],
                                         input=data).decode("ascii").strip()
        if ssl.cert_time_to_seconds(expiry.removeprefix("notAfter=")) < time.time():
            expired.append(path.name)
    if not expired:
        raise RuntimeError("pinned fixture no longer exercises expired roots on this clock")
    binary = build(profile, "roots")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        data = hashlib.shake_256(b"DD exact public file comparison").digest(1048576)
        for size in (1, 7, 8, 9, 63, 64, 65, 127, 128, 129, 4095, *range(4096, 4105), 8191, *range(8192, 8201),
                     16383, 16384, 16385, 262143, 262144, 262145, 524287, 524288, 524289, 1048575, 1048576):
            (directory / "ca-certificates.crt").write_bytes(data[:size])
            match = subprocess.run([binary, "--allow-files", directory, "--", directory, "match"],
                                   capture_output=True, check=True, timeout=10)
            assert not match.stderr and match.stdout == data[:size], size
        print("ok exact file equality, EOF, mutations, failed descriptor, byte tails and 1 MiB cap")
        (directory / "ca-certificates.crt").write_bytes(pem)
        result = subprocess.run([binary, "--allow-files", directory, "--", directory],
                                capture_output=True, check=True, timeout=10)
        if result.stderr or result.stdout != b"".join(der_entries):
            raise RuntimeError("missing, reordered or altered DER in installed snapshot")
    print(f"ok {profile} all {len(parts)} packaged CA entries retained, expired", expired)
    worker_binary = build(profile, public_verify=options.public_verify)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        pem_bytes = (directory / "ca.pem").read_bytes()
        for size in (4095, 4096, 4097, 8192, 1048576):
            (directory / "ca-certificates.crt").write_bytes(pem_bytes.ljust(size, b"\n"))
            strict = subprocess.run([binary, "--allow-files", directory, "--", directory, "strict"],
                                    capture_output=True, check=True, timeout=10)
            assert not strict.stderr and strict.stdout == (directory / "ca.der").read_bytes()
        # B19 runtime fault injection: EINTR retry on data and EOF reads,
        # short-read fallback through the same open fd, and negative errno propagation.
        import re
        pread_re = re.compile(r"^pread64\((\d+), .*, (\d+), (\d+)\)\s+=\s+(-?\d+)(.*)")
        def parse_preads(path):
            parsed = []
            for line in path.read_text().splitlines():
                if not line.startswith("pread64("):
                    continue
                m = pread_re.match(line)
                assert m, line
                parsed.append((int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), "(INJECTED)" in m.group(5)))
            return parsed

        (directory / "ca-certificates.crt").write_bytes(pem_bytes.ljust(8192, b"\n"))
        trace = directory / "b19.trace"
        base = subprocess.run(["strace", "-qq", "-o", trace, "-e", "trace=pread64",
                               binary, "--allow-files", directory, "--", directory, "fault"],
                              capture_output=True, check=True, timeout=10)
        assert base.stderr == b"gen=1\n" and base.stdout == (directory / "ca.der").read_bytes()
        reads = parse_preads(trace)
        data_call = next(i for i, (_, cnt, off, ret, _) in enumerate(reads, 1) if (cnt, off, ret) == (8192, 0, 8192))
        eof_call = data_call + 1
        assert reads[eof_call - 1][0] == reads[data_call - 1][0] and reads[eof_call - 1][1:4] == (1, 8192, 0), reads
        for spec, want_err, want_out, want_seq in (
            (f"pread64:error=EINTR:when={data_call}", b"gen=1\n", (directory / "ca.der").read_bytes(),
             [(8192, 0, -1, True), (8192, 0, 8192, False), (1, 8192, 0, False)]),
            (f"pread64:error=EINTR:when={eof_call}", b"gen=1\n", (directory / "ca.der").read_bytes(),
             [(8192, 0, 8192, False), (1, 8192, -1, True), (1, 8192, 0, False)]),
            (f"pread64:retval=4096:when={data_call}", b"gen=1\n", (directory / "ca.der").read_bytes(),
             [(8192, 0, 4096, True), (4096, 0, 4096, False), (4096, 4096, 4096, False), (1, 8192, 0, False)]),
            (f"pread64:error=EIO:when={data_call}", b"rejected\n", b"",
             [(8192, 0, -1, True)]),
        ):
            fault_trace = directory / "fault.trace"
            run = subprocess.run(["strace", "-qq", "-o", fault_trace, "-e", "trace=pread64",
                                  "-e", "inject=" + spec,
                                  binary, "--allow-files", directory, "--", directory, "fault"],
                                 capture_output=True, check=True, timeout=10)
            fault_reads = parse_preads(fault_trace)
            second = fault_reads[data_call - 1:]
            assert second and len({fd for fd, *_ in second}) == 1, (spec, second)
            assert [(cnt, off, ret, inj) for _, cnt, off, ret, inj in second] == want_seq, (spec, second)
            assert run.stderr == want_err and run.stdout == want_out, (spec, run.stderr, len(run.stdout))
        print("ok strict import clock window, inclusive boundaries, B19 EINTR/short-read/EIO faults and reuse")
        (directory / "trust").mkdir()
        bundle.installed(worker_binary, directory, worker, expected_worker, distro=pem)
        pool = build(profile, "dd_pool", public_verify=options.public_verify)
        rotation.check(worker_binary, pool, directory, payload(), worker, expected_worker, pem)
    print("ok pinned package, controlled chains and stock libcurl on loopback")


if __name__ == "__main__":
    main()
