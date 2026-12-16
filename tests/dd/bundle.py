"""Supervisor-supplied Linux PEM snapshot. Never install the fixture CA."""
import base64
import os
import subprocess

from reference import FIXED, installed_reference, oracle


def check(binary, directory, worker, expected_worker):
    root = (directory / "ca.pem").read_bytes()
    other = (directory / "unrelated.pem").read_bytes()
    path = directory / "trust" / "ca-certificates.crt"

    def replace(contents):
        pending = path.with_suffix(".new")
        pending.write_bytes(contents)
        pending.replace(path)

    def attempt(response=None, **opts):
        return worker(binary, directory, response, mode="goose-bundle", **opts)

    def invalid():
        # The worker and legacy process must both remain off the network.
        assert attempt() == {"error": "missing trust roots"}
        assert worker(binary, directory, None, mode="goose-installed") == {
            "error": "missing trust roots"}

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    def anchor(name, constraints, usage):
        openssl("req", "-new", "-x509", "-key", "ca.key", "-days", "1",
                "-subj", "/CN=ca", "-addext", "subjectKeyIdentifier=hash",
                "-addext", "basicConstraints=critical,CA:TRUE" + constraints,
                "-addext", "keyUsage=critical," + usage, "-out", name + ".pem")
        return (directory / (name + ".pem")).read_bytes()

    invalid()
    path.symlink_to("../ca.pem")
    invalid()
    path.unlink()
    # Also reject a symlink to a valid file inside the grant.
    (path.parent / "valid").write_bytes(root)
    path.symlink_to("valid")
    invalid()
    path.unlink()
    os.mkfifo(path)
    invalid()
    path.unlink()
    path.mkdir()
    invalid()
    path.rmdir()
    wrong_usage = anchor("wrong_usage", "", "digitalSignature")
    openssl("ca", "-batch", "-config", "ca.cnf", "-in", "issuer.csr",
            "-extensions", "issuing_ca", "-startdate", "200101000000Z",
            "-enddate", "200102000000Z", "-notext", "-out", "expired_ca.pem")
    expired = (directory / "expired_ca.pem").read_bytes()
    leaf = (directory / "leaf.pem").read_bytes()
    begin = b"-----BEGIN CERTIFICATE-----\n"
    end = b"-----END CERTIFICATE-----\n"
    too_big = base64.encodebytes(bytes(65537)).replace(b"\n", b"")
    too_big = b"".join(too_big[i:i+64] + b"\n" for i in range(0, len(too_big), 64))
    for bad in [b"", b"\n", root + b"garbage", root + root[:-40], root + leaf,
                root + wrong_usage, root + expired, root + begin + b"!!!!\n" + end,
                root + begin + b"YWJj\n" + end, root + begin + too_big + end,
                root * 513, root.ljust(1048577, b"\n")]:
        replace(bad)
        invalid()
    print("ok DD bounded Linux trust source, no partial loads, invalid CA, usage and time")

    # Boundary counts are inclusive. Count blocks even for repeated anchors.
    replace((root * 512).ljust(1048576, b"\n"))
    assert attempt(FIXED) == expected_worker(oracle(directory, FIXED))
    replace(b"\r\n" + other.replace(b"\n", b"\r\n") + b"\n" + root.rstrip())
    for cert in ["leaf", "chain"]:
        assert attempt(FIXED, cert=cert) == expected_worker(oracle(directory, FIXED, cert=cert))
    for opts in [dict(host="other.test"), dict(cert="expired"), dict(cert="future"),
                 dict(cert="wrong_eku"), dict(cert="bad_sig"), dict(cert="issued")]:
        assert attempt(FIXED, reject=True, **opts)["error"].startswith("TLS")

    # Same CA subject and key with pathLenConstraint=0. A direct leaf
    # remains valid. An otherwise valid intermediate path must now fail.
    replace(anchor("limited", ",pathlen:0", "keyCertSign,cRLSign"))
    assert attempt(FIXED) == expected_worker(oracle(directory, FIXED, roots="limited"))
    assert oracle(directory, FIXED, roots="limited", cert="chain", reject=True).status < 0
    assert attempt(FIXED, cert="chain", reject=True)["error"].startswith("TLS")
    assert worker(binary, directory, FIXED, mode="goose-installed") == expected_worker(
        oracle(directory, FIXED, roots="limited"))
    constrained = worker(binary, directory, FIXED, mode="goose-installed", cert="chain", reject=True)
    assert constrained["error"].startswith("TLS")
    replace(other)
    assert attempt(FIXED, reject=True)["error"].startswith("TLS")
    replace(root)
    assert attempt(FIXED) == expected_worker(oracle(directory, FIXED))
    # No ambient switch from the installed libcurl trust to the private CA.
    result = worker(binary, directory, FIXED, mode="system", reject=True)
    assert "certificate" in result["error"].lower()
    print("ok DD explicit bundle, chain depth, TLS negatives, replacement and system isolation")
    installed(binary, directory, worker, expected_worker)


def installed(binary, directory, worker, expected_worker, distro=b""):
    path = directory / "trust" / "ca-certificates.crt"

    def request(response=None, **opts):
        return worker(binary, directory, response, mode="goose-installed", **opts)

    for data, cert, accept, result in installed_reference(directory, distro):
        path.write_bytes(data)
        actual = request(FIXED, cert=cert, reject=not accept)
        if accept:
            assert actual == expected_worker(result), actual
        else:
            assert actual["error"].startswith("TLS"), actual

    root = (directory / "ca.pem").read_bytes()
    old = (directory / "old_root.pem").read_bytes()
    mixed = distro + old + root
    path.write_bytes(mixed)
    # Strict explicit mode still requires every supplied root to be current.
    error = {"error": "missing trust roots"}
    assert worker(binary, directory, None, mode="goose-bundle") == error
    for opts in [dict(host="other.test"), dict(cert="bad_sig"), dict(cert="future"),
                 dict(cert="issued")]:
        assert request(FIXED, reject=True, **opts)["error"].startswith("TLS")

    # Even an expired certificate must be structurally supported. Exercise
    # unknown OIDs independently of validity, and reject the entire snapshot.
    unsupported = []
    der = base64.b64decode(b"".join(old.splitlines()[1:-1]), validate=True)
    for oid in ("06082a8648ce3d040302", "06082a8648ce3d030107"):
        pattern = bytes.fromhex(oid)
        assert pattern in der
        modified = der.replace(pattern, pattern[:-1] + b"\x7f")
        encoded = base64.b64encode(modified)
        unsupported.append(b"-----BEGIN CERTIFICATE-----\n" +
                           b"".join(encoded[i:i+64] + b"\n" for i in range(0, len(encoded), 64)) +
                           b"-----END CERTIFICATE-----\n")
    for name in ("old_ku", "old_eku", "old_ext", "future_root", "expired", "issuer"):
        unsupported.append((directory / (name + ".pem")).read_bytes())
    for bad in unsupported + [old[:-42], b"garbage\n"]:
        path.write_bytes(mixed + bad)
        assert request() == error
    print("ok DD installed CA set, rotation, expired issuer, no partial import or replay")
