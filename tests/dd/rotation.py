"""D7. Replace only disposable immutable files inside a trusted grant."""
import os
import select

from peer import context, serve
from reference import FIXED, PARTIAL, certificate_rejected, oracle
from slots import slots


def check(binary, pool, directory, payload, worker, expected_worker, distro):
    etc = directory / "etc"
    deb = etc / "ssl/certs/ca-certificates.crt"
    rpm = etc / "pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
    for path in (deb, rpm):
        path.parent.mkdir(parents=True)
    old, new = [distro + (directory / name).read_bytes() for name in ("ca.pem", "renewed.pem")]
    size = max(len(old), len(new))
    old, new = old.ljust(size, b"\n"), new.ljust(size, b"\n")
    expected = None
    for data, good, bad in [(old, "leaf", "old_child"), (new, "old_child", "leaf")]:
        (directory / "generation.pem").write_bytes(data)
        result = expected_worker(oracle(directory, FIXED, roots="generation", cert=good))
        assert result["status"] == 200 and (expected is None or expected == result)
        expected = result
        failure = oracle(directory, FIXED, roots="generation", cert=bad, reject=True)
        certificate_rejected(failure, bad)

    def replace(data):
        pending = deb.with_suffix(".new")
        pending.write_bytes(data)
        os.utime(pending, ns=(1700000000000000000,) * 2)
        pending.replace(deb)

    missing = {"error": "missing trust roots"}
    rpm.write_bytes(new)
    assert worker(binary, directory, None, mode="goose-debian") == missing
    replace(old)
    for mode, good, bad in [("goose-debian", "leaf", "old_child"),
                            ("goose-rhel", "old_child", "leaf")]:
        assert worker(binary, directory, FIXED, mode=mode, cert=good) == expected
        assert worker(binary, directory, FIXED, mode=mode, cert=bad, reject=True)["error"].startswith("TLS")
        denied = worker(binary, directory, None, mode=mode, rules="")
        assert denied == {"error": "destination not allowed by egress_allow_hosts"}
    assert worker(binary, directory, None, mode="goose-installed") == missing
    print("ok explicit error, Debian and extracted PEM layouts, isolated grants and DD policy")

    def exercise(sock, accepted, submit, finish, cancel, descriptors):
        # Reaching TCP proves each worker has already acquired its CA pool.
        # Queue #5 before rename, while all four are occupied. Only the
        # worker released below can acquire any new work until we free them.
        peers = [accepted() for _ in range(4)]
        submit(5, 5)
        before = deb.stat()
        replace(new)
        after = deb.stat()
        assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
        assert before.st_ino != after.st_ino
        serve(peers.pop(), context(directory), FIXED)
        first, realm, slot, result = finish(4)
        assert 1 <= first <= 4 and slot == first - 1 and realm == 7 + first % 2 and result == expected
        serve(sock, context(directory, "old_child"), FIXED)
        assert finish(3) == (5, 7, 4, expected)

        def single(seq, result, cert=None, cancel_body=False):
            submit(seq, 4)
            if cert:
                serve(sock, context(directory, cert), PARTIAL if cancel_body else FIXED,
                      reject=cert == "leaf", stall="cancel" if cancel_body else None,
                      wake=lambda: cancel(seq, 4))
            assert finish(3) == (seq, 7, slot, result)
            assert not select.select([sock], [], [], 0)[0], "replay or stale trust"

        tls_error = {"error": "TLS verification or handshake failed"}
        single(6, tls_error, "leaf")
        replace(new + b"garbage\n")
        single(7, missing)
        replace(new)
        single(8, expected, "old_child")
        deb.unlink()
        single(9, missing)
        replace(new)
        single(10, expected, "old_child")
        single(11, {"error": "cancelled"}, "old_child", cancel_body=True)
        # The other three still complete under their original trust.
        remaining = set(range(1, 5)) - {first}
        for count, peer in enumerate(peers):
            serve(peer, context(directory), FIXED)
            seq, realm, index, result = finish(2 - count)
            remaining.remove(seq)
            assert realm == 7 + seq % 2 and index == seq - 1 and result == expected
        descriptors()

        # Force all four old/new workers through both sides of the change.
        for start, data, cert, reject in [(12, new, "leaf", True), (16, new, "old_child", False),
                                          (20, old, "old_child", True), (24, old, "leaf", False)]:
            replace(data)
            for i in range(4):
                submit(start + i, i + 1)
            wave = [accepted() for _ in range(4)]
            seen = set()
            for count, peer in enumerate(wave):
                serve(peer, context(directory, cert), FIXED, reject=reject)
                seq, realm, index, result = finish(3 - count)
                assert seq == start + index and realm == 7
                assert result == (tls_error if reject else expected)
                seen.add(index)
            assert seen == set(range(4))
            descriptors()

        # Every worker now holds the original generation. Exercise verification
        # on cache hits, with a fresh stock result for each peer failure.
        (directory / "generation.pem").write_bytes(old)
        for seq, cert in enumerate(("expired", "future", "wrong_eku", "bad_sig", "issued"), 28):
            failed = oracle(directory, FIXED, roots="generation", cert=cert, reject=True)
            certificate_rejected(failed, cert)
            submit(seq, 1)
            serve(sock, context(directory, cert), FIXED, reject=True)
            assert finish(0) == (seq, 7, 0, tls_error)
        descriptors()

    slots(pool, directory, payload, expected, rotation=exercise)
    print("ok pinned CA rotation, queued work, old and new TLS, invalidation, recovery, cancellation, join")
