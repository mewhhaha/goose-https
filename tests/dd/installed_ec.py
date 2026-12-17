"""Check installed P-521 anchors independently of distribution packages."""
from pathlib import Path
import ssl
import subprocess
import tempfile

from native import build


def check(binary, directory):
    subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-days", "1",
                    "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp521r1", "-sha512",
                    "-subj", "/CN=Installed test root", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-keyout", "key", "-out", "ca"], cwd=directory, check=True)
    cert = (directory/"ca").read_bytes()
    expected = ssl.PEM_cert_to_DER_cert(cert.decode("ascii"))
    for data, valid in ((b"# root\n"+cert, True), (cert.replace(b"-----\n", b"-----\n# inside\n", 1), False),
                        (cert+b"unrecognized\n", False)):
        (directory/"ca-certificates.crt").write_bytes(data)
        reply = subprocess.run([binary, "--allow-files", directory, "--", directory, "installed"],
                               check=True, capture_output=True, timeout=10)
        assert (reply.stdout, reply.stderr) == ((expected, b"") if valid else (b"", b"rejected\n"))


if __name__ == "__main__":
    for profile in ("fast", "release"):
        with tempfile.TemporaryDirectory() as tmp:
            check(build(profile, "roots"), Path(tmp))
        print("PASS installed EC root", profile, flush=True)
