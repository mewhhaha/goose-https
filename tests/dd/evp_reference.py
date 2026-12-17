"""D30. Run DD's native EVP implementation in a separate reference process."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from server_build import BUILD, packages
from stage import REV


def check():
    if not __debug__:
        raise SystemExit("assertions required")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        _, _, event = packages(work)
        assert event.dd.REV == REV
        dd = event.dd.unpack_dd(work)
        for path, digest in [
            ("host/native/crypto.c", "723e802d1f31156b0e7e1d0ff755ddf5194ffad8eb94b7392d69024a9d4fa2cc"),
            ("src/platform/crypto.goose", "d403601d984d69c83f9cdedea72882f87a96205907691be592a55fd01580c44d"),
        ]:
            assert sha256((dd/path).read_bytes()).hexdigest() == digest
        version = subprocess.check_output(["dpkg-query","-W","-f=${Version}","libssl3t64"],text=True)
        if version not in ("3.5.7-1~deb13u3","3.5.10-1~deb13u1"):
            raise SystemExit("NOT RUN unpinned stock libcrypto "+version)
        print("DD native reference", REV, "libssl3t64", version, flush=True)
        oracle = work/"stock-evp"
        subprocess.run(["gcc","-O2","-Wall","-Wextra","-Werror","-I",dd/"host/native",
                        Path(__file__).with_name("evp_oracle.c"),"-lcrypto","-o",oracle],check=True)
        report = subprocess.check_output([oracle], cwd=work, timeout=10, text=True)
        assert report.splitlines()[0].split()[:2] == ["OpenSSL",version.split("-")[0]]
        print(report,end="")
    print("BLOCKED candidate WebCrypto. No WebCrypto provider linked or executed in Goose.")


if __name__ == "__main__":
    check()
