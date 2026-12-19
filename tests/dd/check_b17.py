"""Protect the latency decision from incomplete or instrumented input."""
from pathlib import Path
from tempfile import TemporaryDirectory

from hotspots import summarize
from b17 import ARMS, B18, B19, B20, CELLS, beats_stock, read, compare


def check():
    assert beats_stock(5, (0.90, 0.95), (1.0, 0.95))
    assert not beats_stock(4, (0.90, 0.95), (1.0, 0.95))
    assert not beats_stock(6, (0.90, 0.96), (1.0, 0.95))
    assert not beats_stock(6, (0.90, 0.95), (1.0, 1.01))
    evidence = Path(__file__).resolve().parents[2] / "docs/benchmarks/b17"
    data = (evidence / "decode-release-wall.txt").read_text()
    profile, rows = read(data.splitlines())
    assert profile == "release"
    small = ("3B", "fresh")
    wins, ratios = compare(rows[small, "goose"], rows[small, "before"])
    assert wins == 0 and ratios[0] < 1 and ratios[1] > 1.05
    # Lower p50 and p95 on disjoint rounds cannot count as a paired win.
    assert compare([(0, 1, 5), (0, 3, 3)] * 3, [(0, 2, 4)] * 6) == (0, (1, 1))
    for bad in [data.split("round=6")[0], data + data,
                data.replace("instrumented=False", "instrumented=True", 1),
                data.replace("handshakes_including_warmup=25", "handshakes_including_warmup=1", 1),
                data.replace("records=5", "records=1", 1), data.replace("n=24 ", "n=23 ", 1)]:
        try:
            read(bad.splitlines())
        except (StopIteration, AssertionError):
            continue
        raise AssertionError("accepted incomplete or mismatched trial")

    # A missing timer or truncated transfer must not appear as zero cost.
    trial = evidence.parent / "b18"
    for profile in ("fast", "release"):
        # Recheck the adoption decision against the archived wall runs.
        wall = trial / f"lean-{profile}-wall.txt"
        mode, results = read(wall.read_text().splitlines())
        assert mode == profile
        for cell in CELLS:
            baseline, candidate, stock = (results[cell, arm] for arm in ARMS)
            _, ratios = compare(candidate, baseline)
            assert max(ratios) < 1.05
            for old, new, ref in zip(baseline, candidate, stock, strict=True):
                assert ref[1] < new[1]
                if cell == ("3B", "reused"):
                    assert new[1] < old[1] and new[3] < old[3]  # p50 wall and CPU
        source = trial / f"lean-{profile}-trace.txt"
        groups = summarize(source)
        assert len(groups) == 8 and all(len(group) == 3 for group in groups.values())
        data = source.read_text()
        with TemporaryDirectory() as work:
            path = Path(work)/"broken.txt"
            for bad in (data.rsplit("open_aead before-minus-goose", 1)[0],
                        data.replace("open_ctr=", "unknown=", 1),
                        data.replace("records=5 ", "records=1 ", 1),
                        data.replace("instrumented=True", "instrumented=False", 1)):
                path.write_text(bad)
                try:
                    summarize(path)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted incomplete or mismatched profile")

    trial = evidence.parent / "b19"
    for profile in ("fast", "release"):
        lines = (trial/f"{profile}-wall.txt").read_text().splitlines()
        assert lines[0].split()[3] == B18
        mode, results = read(lines)
        assert mode == profile
        for cell in CELLS:
            baseline, candidate, stock = (results[cell, arm] for arm in ARMS)
            both, ratios = compare(candidate, baseline)
            assert max(ratios) < 1.05
            if cell[1] == "reused":
                assert both >= 5 and max(ratios) < 0.95
            assert compare(candidate, stock)[0] == 0
        source = trial/f"{profile}-trace.txt"
        data = source.read_text()
        assert data.splitlines()[0].split()[3] == B18
        summarize(source)
        with TemporaryDirectory() as work:
            path = Path(work)/"broken.txt"
            for bad in (data.replace("trust_io=0.000", "trust_io=1.000", 1),
                        data.replace("trust_match=", "missing=", 1),
                        data.replace("ca_checks=1.0", "ca_checks=0.0", 1),
                        data.replace("cv_checks=1.0", "cv_checks=0.0", 1),
                        data.replace("app_records=5.0", "app_records=4.0", 1)):
                path.write_text(bad)
                try:
                    summarize(path)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted inconsistent trust or record accounting")

    # The fresh gains are real in these samples. Do not lose the fast
    # reuse regression or silently attribute a joint span to two calls.
    trial = evidence.parent / "b20"
    for profile in ("fast", "release"):
        lines = (trial/f"{profile}-wall.txt").read_text().splitlines()
        assert lines[0].split()[3] == B19
        mode, results = read(lines)
        assert mode == profile
        guard = True
        for cell in CELLS:
            baseline, candidate, stock = (results[cell, arm] for arm in ARMS)
            both, ratios = compare(candidate, baseline)
            guard &= max(ratios) < 1.05
            if cell[1] == "fresh":
                assert both == 6 and max(ratios) < 0.60
            if profile == "fast" and cell == ("3B", "reused"):
                assert ratios[1] > 1.4
            assert compare(candidate, stock)[0] == 0
        assert guard == (profile == "release")
        source = trial/f"{profile}-trace.txt"
        data = source.read_text()
        assert data.splitlines()[0].split()[3] == B19
        summarize(source)
        with TemporaryDirectory() as work:
            path = Path(work)/"broken.txt"
            for bad in (data.replace("ca_joint_mul=", "ca_generator_mul=", 1),
                        data.replace("cv_joint_mul=0.000", "cv_joint_mul=1.000", 1),
                        data.replace("ca_checks=1.0", "ca_checks=0.0", 1),
                        data.replace("trust_io=0.000", "trust_io=1.000", 1)):
                path.write_text(bad)
                try:
                    summarize(path)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted inconsistent public-verifier evidence")

    # Two distinct CPUs, same controls, stock and candidate. The socket
    # timer fell on both. Only one of four matrices cleared the guard.
    trial = evidence.parent / "b21"
    for profile in ("fast", "release"):
        identity = {}
        for cpu in ("cpu2", "cpu4"):
            directory = trial/cpu
            for kind in ("wall", "trace"):
                path = directory/f"{profile}-{kind}.txt"
                lines = path.read_text().splitlines()
                assert lines[0].split()[3] == B20
                assert lines[0] == identity.setdefault(kind, lines[0])
                if kind == "trace":
                    trace = summarize(path)
                    for key in ("before", "goose"):
                        setup = sorted(row["socket_setup"] for row in trace[key, ("3B", "reused")])[1]
                        assert setup > 10 if key == "before" else 0 < setup < 5
                    continue
                mode, results = read(lines)
                assert mode == profile
                guard = True
                for cell in CELLS:
                    baseline, candidate, stock = (results[cell, arm] for arm in ARMS)
                    _, ratios = compare(candidate, baseline)
                    guard &= max(ratios) < 1.05
                    if cell == ("3B", "reused"):
                        assert ratios[0] < 0.90
                    assert compare(candidate, stock)[1][0] > 1
                assert guard == (cpu == "cpu2" and profile == "release")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    check()
