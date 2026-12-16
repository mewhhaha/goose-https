"""OpenSSL-generated CA rotation and expiry cases for the installed snapshot."""
import subprocess


def generate(directory):
    def openssl(*args):
        result = subprocess.run(["openssl", *args], cwd=directory, capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stderr.decode())

    def issue(name, ca, key):
        openssl("x509", "-req", "-sha256", "-in", "leaf.csr", "-days", "1",
                "-CA", ca + ".pem", "-CAkey", key + ".key", "-set_serial", "15",
                "-extfile", "ca.cnf", "-extensions", "leaf", "-out", name + ".pem")

    # The current and expired CA have the same subject but different keys.
    # No matching authority key ID can turn the wrong signer into a valid path.
    openssl("req", "-new", "-key", "unrelated.key", "-subj", "/CN=ca", "-out", "old.csr")
    with (directory / "ca.cnf").open("a") as config:
        for section, extra in [("old_root", "keyUsage=critical,keyCertSign"),
                               ("old_ku", "keyUsage=critical,digitalSignature"),
                               ("old_eku", "extendedKeyUsage=clientAuth"),
                               ("old_ext", "1.2.3.4=critical,DER:01:01:FF")]:
            config.write(f"[{section}]\nsubjectKeyIdentifier=hash\n"
                         f"basicConstraints=critical,CA:TRUE\n{extra}\n")
    for name in ("old_root", "old_ku", "old_eku", "old_ext", "future_root"):
        dates = ("20990101000000Z", "20990102000000Z") if name == "future_root" else (
            "200101000000Z", "200102000000Z")
        openssl("ca", "-batch", "-config", "ca.cnf", "-selfsign", "-keyfile", "unrelated.key",
                "-in", "old.csr", "-extensions", "old_root" if name == "future_root" else name,
                "-startdate", dates[0], "-enddate", dates[1], "-notext", "-out", name + ".pem")
    issue("old_child", "old_root", "unrelated")
    openssl("req", "-new", "-x509", "-key", "unrelated.key", "-subj", "/CN=ca",
            "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "subjectKeyIdentifier=hash", "-addext", "keyUsage=critical,keyCertSign",
            "-out", "renewed.pem")
    openssl("verify", "-purpose", "sslserver", "-verify_hostname", "fixture.test",
            "-CAfile", "renewed.pem", "old_child.pem")
    # Check the leaf is current and its signature is correct. OpenSSL must
    # identify the expired issuer at depth 1, never a leaf or hostname error.
    check = subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname",
                            "fixture.test", "-CAfile", "old_root.pem", "old_child.pem"],
                           cwd=directory, capture_output=True)
    if check.returncode != 2 or b"error 10 at 1 depth lookup" not in check.stderr:
        raise RuntimeError(check.stderr)
    openssl("x509", "-in", "old_child.pem", "-checkend", "0", "-noout")

    # 24 Debian anchors carry a historical RSA/SHA-1 self-signature.
    # The actual child signature and CertificateVerify remain modern.
    openssl("req", "-new", "-x509", "-sha1", "-nodes", "-newkey", "rsa:2048",
            "-days", "1", "-subj", "/CN=legacy", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash",
            "-keyout", "legacy.key", "-out", "legacy.pem")
    issue("legacy_child", "legacy", "legacy")


def cases(directory, distro=b""):
    def pem(name):
        return (directory / (name + ".pem")).read_bytes()

    good, old = pem("ca"), pem("old_root")
    mixed = distro + old + good
    if distro:
        yield "unmodified Debian", distro, "leaf", False
    yield "mixed old first", mixed, "leaf", True
    yield "mixed old last", good + distro + old, "chain", True
    yield "expired root only", old, "old_child", False
    yield "renewed signer", distro + pem("renewed"), "old_child", True
    yield "expired plus renewed signer", distro + old + pem("renewed"), "old_child", True
    yield "expired signer, unrelated current CA", mixed, "old_child", False
    yield "valid anchor removed", distro + old, "leaf", False
    yield "legacy root with SHA-256 child", distro + pem("legacy"), "legacy_child", True
    yield "expired leaf", mixed, "expired", False
    yield "wrong EKU", mixed, "wrong_eku", False
