"""Managed Debian generations. No system writes or network beyond loopback."""
import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from compare import worker
from distro import package
from native import build
from reference import FIXED, build_reference, certificates

GENERATOR = Path("/usr/sbin/update-ca-certificates")
SHA256 = "2cb06c85b5f01c4f6b72c3983d9f66d44aac0a7ac997ee55e7e429aedbc3934d"
BUNDLE = "ca-certificates.crt"
SOURCE = "../../../usr/share/ca-certificates"
EXTRA = "../../../usr/local/share/ca-certificates"
ADDITION = "managed/fixture.crt"


@lru_cache(maxsize=512)
def subject(pem):
    value = subprocess.check_output(["openssl", "x509", "-subject_hash", "-noout"], input=pem)
    assert re.fullmatch(rb"[0-9a-f]{8}\n", value)
    return value.decode().strip()


def generate(root, inventory, disabled):
    # Relative targets work both inside the test chroot and from the
    # supervisor. The generator changes cwd to the output directory.
    output = root / "etc/ssl/certs"
    output.mkdir(parents=True)
    (root / "usr/local/share/ca-certificates").mkdir(parents=True)
    config = root / "etc/ca-certificates.conf"
    lines = ["# pinned Mozilla inventory and managed test package", ""]
    for name, data in inventory.items():
        item = root / "usr/share/ca-certificates" / name
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_bytes(data)
        lines.append(("!" if name in disabled else "") + name)
    config.write_text("\n".join(lines) + "\n")
    subprocess.run([GENERATOR, "--fresh", "--certsconf", config, "--certsdir", SOURCE,
                    "--localcertsdir", EXTRA, "--etccertsdir", output,
                    "--hooksdir", root / "empty-hooks"], capture_output=True, check=True)
    return output


def regular(path, maximum):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise ValueError("unsupported file")
    return path.read_bytes()


def coherent(root, inventory):
    # Test supervisor over a private, immutable staging tree. The inventory
    # comes from the pinned package and issuer generator, never the tree.
    certs = root / "etc/ssl/certs"
    config = regular(root / "etc/ca-certificates.conf", 65536)
    if not config.endswith(b"\n") or len(inventory) > 512 or any((certs / EXTRA).iterdir()):
        return False
    seen, links, hashes = set(), {}, defaultdict(set)
    expected = bytearray()
    for line in config.decode().split("\n"):
        if not line or line.startswith("#"):
            continue
        name = line.removeprefix("!")
        if name not in inventory or name in seen:
            return False
        seen.add(name)
        if line.startswith("!"):
            continue
        data = inventory[name]
        if regular(certs / SOURCE / name, 1048576) != data:
            return False
        expected.extend(data)
        link = Path(name).stem + ".pem"
        if link in links or len(expected) > 1048576:
            return False
        links[link] = SOURCE + "/" + name
        hashes[subject(data)].add(link)
    if seen != set(inventory) or regular(certs / BUNDLE, 1048576) != expected:
        return False
    names = {BUNDLE, *links}
    for link, target in links.items():
        if os.readlink(certs / link) != target:
            return False
    for key, group in hashes.items():
        slots = {f"{key}.{n}" for n in range(len(group))}
        if {os.readlink(certs / item) for item in slots} != group:
            return False
        names.update(slots)
    return names == {p.name for p in certs.iterdir()}


def select(root, inventory):
    try:
        if coherent(root, inventory):
            return "goose-debian"
    except (OSError, ValueError):
        pass
    return "deny-trust"


def check(profile, candidate_only):
    if hashlib.sha256(GENERATOR.read_bytes()).hexdigest() != SHA256:
        raise SystemExit("NOT RUN unsupported Debian CA generator")
    if not candidate_only:
        for name, version in [("libcurl4t64", "8.14.1-2+deb13u7"),
                              ("libssl3t64", "3.5.10-1~deb13u1")]:
            if subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", name]).decode() != version:
                raise SystemExit(f"NOT RUN expected {name}={version}")
    files, parts, _ = package()
    inventory = {"mozilla/" + path.name: data for path, data in zip(files, parts, strict=True)}
    binary = build(profile)
    build_reference()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        inventory[ADDITION] = (directory / "ca.pem").read_bytes()
        for label, enabled in [("disabled", False), ("added", True),
                               ("removed", False), ("restored", True)]:
            root = directory / label
            certs = generate(root, inventory, set() if enabled else {ADDITION})

            def attempt(mode, accepted, **opts):
                reply = worker(binary, directory, FIXED, mode=mode, sysroot=root,
                               reject=not accepted, **opts)
                if accepted:
                    assert reply["status"] == 200 and reply["body_b64"] == "eAB5", reply
                else:
                    assert "error" in reply and ("certificate" in reply["error"].lower()
                                                if mode == "system" else reply["error"].startswith("TLS")), reply
                return reply

            def refused():
                mode = select(root, inventory)
                assert mode == "deny-trust"
                assert worker(binary, directory, None, mode=mode) == {"error": "unsupported trust policy"}

            candidate = select(root, inventory)
            assert candidate == "goose-debian", label
            result = attempt(candidate, enabled)
            if not candidate_only:
                baseline = attempt("system", enabled)
                if enabled:
                    assert result == baseline
            if enabled:
                for mode in ([candidate] if candidate_only else [candidate, "system"]):
                    attempt(mode, False, host="other.test")
                    attempt(mode, False, cert="wrong_eku")
                    denied = worker(binary, directory, None, mode=mode, rules="", sysroot=root)
                    assert denied == {"error": "destination not allowed by egress_allow_hosts"}
            print("ok active Debian", label, len(list(certs.glob("*.pem"))), "enabled")

            if label == "removed":
                # A removed file may still authenticate via a leftover
                # CAPATH hash, even though it is absent from CAINFO.
                extra = certs / (subject(inventory[ADDITION]) + ".0")
                extra.symlink_to(SOURCE + "/" + ADDITION)
                refused()
                if not candidate_only:
                    attempt("system", True)
                extra.unlink()
                assert select(root, inventory) == candidate
                with (certs / BUNDLE).open("ab") as out:
                    out.write(inventory[ADDITION])
                refused()
            if label == "restored":
                local = certs / EXTRA / "extra.crt"
                local.write_bytes((directory / "unrelated.pem").read_bytes())
                refused()
                local.unlink()
                conf = root / "etc/ca-certificates.conf"
                original = conf.read_bytes()
                for suffix in (b"!managed/fixture.crt\n", b"unknown.crt\n", b"../outside.crt\n"):
                    conf.write_bytes(original + suffix)
                    refused()
        print("ok refusal before TCP for contradictory active policy, local additions and mixed updates")
        if candidate_only:
            print("NOT RUN stock defaults, needs pinned CI image and child chroot")
        else:
            print("ok real libcurl default CAINFO and CAPATH, including hash-only stale trust")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Tests require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=("fast", "release"))
    parser.add_argument("--candidate-only", action="store_true")
    options = parser.parse_args()
    check(options.profile, options.candidate_only)
