"""Profile-guided optimization of the checked direct worker on disposable fixtures."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, "tests/dd")
from b17 import B20, BUILDS, STOCK
from bench import endpoint, PACKET, LARGE
from distro import package
from native import BUILD, build, install_file_equal, linker
from peer import context, listener, closed, serve
from persistent import paired, connect, request, result
from reference import build_reference, certificates, FIXED, PARTIAL
from stage import DD


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def fixture(root):
    root.mkdir()
    certificates(root)
    trust = root/"trust"
    trust.mkdir()
    (trust/"ca-certificates.crt").write_bytes(package()[2] + (root/"ca.pem").read_bytes())


def negative_chains(directory):
    for name, issuer, host, code in (("bad_host", "ca", "another.test", 62),
                                     ("untrusted", "unrelated", "fixture.test", 20)):
        # Use the same leaf key. Require OpenSSL to accept this chain with
        # its own issuer and name, then reject the worker's actual policy.
        extensions = directory/"extensions.cnf"
        extensions.write_text(f"subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\n"
                              "authorityKeyIdentifier=keyid:always\nkeyUsage=critical,digitalSignature\n"
                              "extendedKeyUsage=serverAuth\n")
        subprocess.run(["openssl", "x509", "-req", "-in", "leaf.csr", "-days", "1",
                        "-CA", issuer+".pem", "-CAkey", issuer+".key", "-set_serial", str(3000+code),
                        "-extfile", extensions, "-out", name+".pem"], cwd=directory, check=True,
                       capture_output=True)
        args = ["openssl", "verify", "-no-CApath", "-no-CAstore", "-purpose", "sslserver"]
        subprocess.run([*args, "-CAfile", issuer+".pem", "-verify_hostname", host, name+".pem"],
                       cwd=directory, check=True, capture_output=True)
        rejected = subprocess.run([*args, "-CAfile", "ca.pem", "-verify_hostname", "fixture.test",
                                   name+".pem"], cwd=directory, text=True, capture_output=True)
        assert rejected.returncode and f"error {code} at 0 depth" in rejected.stderr


def command(binary, directory, listener_socket, cancel, keep):
    trust = directory/"trust"
    return [binary, "--allow-files", trust, "--", trust, "-", "-", str(listener_socket.getsockname()[1]),
            "5000", str(cancel.fileno()), "goose-installed", "on", "keep" if keep else "fresh"]


def train(binary, directory):
    # A separate certificate hierarchy and body sizes from the scored run.
    # Do not train on traffic or store a profile beyond this test.
    ctx = context(directory)
    ctx.set_ecdh_curve("X25519")
    names = []
    ctx.set_servername_callback(lambda conn, host, context: names.append(host))
    cancel, signal = socket.socketpair()
    with listener() as sock, cancel, signal:
        cmd = command(binary, directory, sock, cancel, True)
        with endpoint("goose", cmd, cancel, 8) as (channel, pid):
            for i, size in enumerate((257, 8192, 1024, 49152, 127, 4097, 16384, 2048)):
                body = (bytes(range(256))*((size+255)//256))[:size]
                reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body
                channel.sendall(PACKET)
                if i == 0:
                    peer = connect(sock, ctx)
                request(peer, True)
                peer.sendall(reply)
                result(channel, reply, False, i == 0, i == 0, (len(reply)+16383)//16384, historical=False)
        closed(peer)
        peer.close()
    assert names == ["fixture.test"]


def reject(binary, directory, cert, error, stall=None):
    ctx = context(directory, cert)
    ctx.set_ecdh_curve("X25519")
    cancel, signal = socket.socketpair()
    client, worker = socket.socketpair()
    with listener() as sock, cancel, signal, client, worker:
        client.settimeout(7)
        cmd = command(binary, directory, sock, cancel, False)
        with subprocess.Popen(cmd, stdin=worker, stdout=worker, stderr=subprocess.PIPE,
                              pass_fds=(cancel.fileno(),)) as process:
            worker.close()
            try:
                client.sendall(PACKET)
                serve(sock, ctx, PARTIAL, reject=cert != "leaf", matched=True,
                      stall=stall, wake=lambda: signal.sendall(b"x"))
                assert client.recv(1) == b""
                _, stderr = process.communicate(timeout=6)
                assert process.returncode == 1 and error in stderr, (cert, stderr)
            finally:
                if process.poll() is None:
                    process.kill()


def check(binary, directory):
    for cert in ("expired", "future", "bad_sig", "wrong_eku", "issued", "untrusted", "bad_host"):
        reject(binary, directory, cert, b"TLS verification or handshake failed")
    reject(binary, directory, "leaf", b"incomplete response")
    reject(binary, directory, "leaf", b"cancelled", "cancel")
    reject(binary, directory, "leaf", b"timeout", "timeout")
    train(binary, directory)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["release", "fast"])
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if not __debug__ or len(os.sched_getaffinity(0)) != 1:
        parser.error("use taskset with one CPU and enable assertions")
    profile = args.profile
    current = build(profile, "bench_worker")
    module = current.with_suffix(".wasm")
    assert digest(current) == BUILDS[B20][profile, False]
    build_reference()
    stock = DD / "transport"
    assert digest(stock) == STOCK
    opt = "-O0" if profile == "fast" else "-O2"
    flags = ["--baseline"] if profile == "fast" else []
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        stage = work/"link"
        stage.mkdir()
        compiler = linker(stage, opt, probe=True, bindings=install_file_equal)

        def assemble(name, *options):
            binary = work/name
            subprocess.run([compiler, module, "--backend", "x64", "--guard-pages",
                            *flags, *options, "-o", binary], check=True)
            return binary

        same = assemble("untrained")
        assert digest(same) == digest(current)
        data = work/"profile"
        recorder = assemble("recorder", "--pgo-gen", data)
        fixture(work/"learning")
        train(recorder, work/"learning")
        assert data.is_file() and 0 < data.stat().st_size <= 64 * 1024 * 1024
        print("training bytes", data.stat().st_size, flush=True)
        trained = assemble("trained", "--pgo-use", data)
        print("worker bytes", current.stat().st_size, trained.stat().st_size, flush=True)
        fixture(work/"checks")
        negative_chains(work/"checks")
        for worker in (current, trained):
            check(worker, work/"checks")
            print("PASS", worker.name, "7 TLS rejections, truncation, cancellation, timeout, 8 serial bodies", flush=True)
        if digest(trained) == digest(current):
            raise SystemExit("PGO produced a byte-identical executable")
        if args.check_only:
            return
        fixture(work/"measured")
        print("profile", profile, "control", B20, digest(current), "candidate", digest(trained),
              "curl", digest(stock), flush=True)
        for index in range(6):
            print(f"round={index+1} published=True instrumented=False borrow=False", flush=True)
            for reply in (FIXED, LARGE):
                for keep in (False, True):
                    paired(work/"measured", trained, keep, 24, reply, False, None, current,
                           revision=B20, rotation=index)


if __name__ == "__main__":
    main()
