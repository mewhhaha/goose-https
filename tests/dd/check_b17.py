"""Protect the latency decision from incomplete or instrumented input."""
from pathlib import Path
import re
from statistics import median
from tempfile import TemporaryDirectory

from hotspots import RESIDUALS, driver_summary, summarize, work_summary
from instrument import DRIVER
import handshake_costs
from b17 import ARMS, B18, B19, B20, B45, B46, CELLS, STOCK, beats_stock, read, compare, score


def check_work():
    # The long signature and the long record occur on different requests.
    rows = [dict(chain_sig=s-1, cert_verify=1, seal=1, open_aead=r-1, ca_checks=1, cv_checks=1)
            for s,r in ((1000, 9000), (9000, 1000), (2000, 2000))]
    assert work_summary(rows, [0.012, 0.013, 0.011]) == [
        "verify_p50=2.000", "verify_p95=9.000", "record_p50=2.000", "record_p95=9.000",
        "combined_p50=10.000", "combined_p95=10.000", "rest_p50=3.000", "rest_p95=7.000"]
    for row, elapsed in ((rows[0], []), (rows[0], [0.009]), (dict(rows[0], cv_checks=0), [0.011]),
                         (dict(rows[0], seal=0), [0.011]), (dict(rows[0], chain_sig=0), [0.011])):
        try:
            work_summary([row], elapsed)
        except (AssertionError, ValueError):
            continue
        raise AssertionError("accepted inconsistent same-request work")


def check_driver():
    # Request and response clocks, two independent trees of subintervals.
    row = {k:1000 for k in set(DRIVER).union(*RESIDUALS.values())}
    row.update(worker_total=62000, dispatch=60000, drive=30000, pump=20000,
               configure=3000, trust_read=10000, start=0, handshake_feed=0, seal=1000)
    counters = driver_summary([row], [0.072], True)
    assert "outside=10.000" in counters and "pump_other=14.000" in counters
    assert "trust_read_other=5.000" in counters
    for changes, wall in (({}, [0.011]), ({}, []), ({"emit":0}, [0.072]),
                          ({"trust_match":11000}, [0.072]), ({"policy":20000}, [0.072]),
                          ({"again_total":0}, [0.072]), ({"poll":31000}, [0.072])):
        try:
            driver_summary([row | changes], wall, True)
        except (AssertionError, ValueError):
            continue
        raise AssertionError("accepted inconsistent driver timings")


def check_handshake():
    from handshake_costs import FRESH, DRIVER_ONLY, partition

    row = {key:1000 for key in (*FRESH, *DRIVER_ONLY)}
    row.update(worker_total=32000, dispatch=30000, hello=3000, start=3300, kem=1500, ecdh=900,
               fallback=200, handshake_feed=14000, body_feed=2000, chain_sig=1000,
               cert_verify=1000, seal=1000, open_aead=1000)
    part = partition(row, True)
    assert (part["setup_total"], part["tls_total"], part["driver_only"], part["remaining"]) == (
        15000, 19000, 7000, 6000)
    # Reuse should measure record protection, with no key setup or cleanup.
    kept = row | {key:0 for key in FRESH}
    kept.update(start=0, kem=0, ecdh=0, fallback=0, handshake_feed=0, chain_sig=0, cert_verify=0)
    part = partition(kept, False)
    assert (part["setup_total"], part["tls_total"], part["remaining"]) == (0, 2000, 23000)
    for change in ({"read_hs":0}, {"write_app":15000}, {"wipe_keys":3000}, {"kem":5000},
                   {"worker_total":25000}, {"trust_read":0}, {"cert_verify":0}, {"poll":-1}):
        try:
            partition(row | change, True)
        except AssertionError:
            continue
        raise AssertionError("accepted inconsistent TLS setup or teardown")
    try:
        partition(kept | {"resume_keys":1}, False)
    except AssertionError:
        pass
    else:
        raise AssertionError("accepted key setup on a reused request")

    with TemporaryDirectory() as work:
        source = Path(work)/"handshake.goose"
        source.write_text("changed source")
        try:
            handshake_costs.stage(source)
        except ValueError:
            assert source.read_text() == "changed source"
        else:
            raise AssertionError("instrumented an unrecognized TLS source")


def check_b45(root):
    # Matched goosew v2026.6-11 / wtime-aot v0.18.4 three-arm qualification
    # clearing all four B17 workloads against both e5e40fe control and stock.
    results = score(root)
    assert len(results) == len(CELLS)
    for cell, (release, fast, pairs, stock_ratios, delta, fast_delta) in results.items():
        assert release and fast, (cell, release, fast, pairs, stock_ratios, delta, fast_delta)
        assert pairs >= 5 and max(stock_ratios) <= 0.95 and max(delta) <= 1.0 and max(fast_delta) < 1.05
    for profile in ("release", "fast"):
        wall = root / f"{profile}-wall.txt"
        trace = root / f"{profile}-trace.txt"
        whead = wall.read_text().splitlines()[0].split()
        thead = trace.read_text().splitlines()[0].split()
        assert whead[1] == thead[1] == profile and whead[3] == thead[3] == B45
        assert whead[8] == thead[8] == STOCK and whead[6] != whead[4] and thead[6] != thead[4]
        groups = summarize(trace, require_driver=True)
        for arm in ("before", "goose"):
            for cell in CELLS:
                rows = groups[arm, cell]
                assert len(rows) == 3
                for row in rows:
                    assert row["open_hw"] > 0 and row["open_ctr"] == 0 and row["open_tag"] == 0
                    assert row["trust_io"] == 0 and row["trust_read"] >= row["trust_match"] > 0
        for row in groups["goose", ("3B", "reused")]:
            assert 0 < row["ca_stat"] < row["ca_open"] < row["trust_match"] < row["trust_read"]
    # Negative controls: tampered stock, mixed fused/split AEAD on either arm, or missing round.
    tdata = (root / "release-trace.txt").read_text()
    wdata = (root / "release-wall.txt").read_text()
    fdata = (root / "fast-wall.txt").read_text()
    with TemporaryDirectory() as work:
        tmp = Path(work)
        bad_trace = tmp / "bad-trace.txt"
        def mix_arm_to_split(text, arm):
            # Replace the second median_us row of `arm` with a valid split-mode row
            # (open_hw=0.000, 0 < open_tag, open_ctr <= open_aead) so per-row checks
            # pass and report-wide per-arm AEAD consistency must reject it.
            lines = text.splitlines()
            rows = [i for i, line in enumerate(lines) if line.startswith(f"{arm} median_us ")]
            assert len(rows) >= 2
            idx = rows[1]
            row = lines[idx]
            replaced = re.sub(
                r"open_tag=0\.000 open_ctr=0\.000 open_hw=[0-9]+\.[0-9]+",
                "open_tag=0.100 open_ctr=0.100 open_hw=0.000",
                row,
                count=1,
            )
            assert replaced != row
            lines[idx] = replaced
            return "\n".join(lines) + "\n"
        mixed_before = mix_arm_to_split(tdata, "before")
        mixed_goose = mix_arm_to_split(tdata, "goose")
        for bad in (
            tdata.replace(STOCK, "0" * 64, 1),
            tdata.replace("open_ctr=0.000", "open_ctr=1.000", 1),
            tdata.replace("trust_io=0.000", "trust_io=1.000", 1),
            mixed_before,
            mixed_goose,
        ):
            bad_trace.write_text(bad)
            try:
                summarize(bad_trace, require_driver=True)
            except (AssertionError, KeyError, ValueError):
                continue
            raise AssertionError("accepted tampered B45 trace evidence")
        (tmp / "release-wall.txt").write_text(wdata)
        for bad in (
            fdata.replace(STOCK, "0" * 64, 1),
            fdata.replace(B45, B20, 1),
            fdata.split("round=6")[0],
        ):
            (tmp / "fast-wall.txt").write_text(bad)
            try:
                score(tmp)
            except (AssertionError, KeyError, ValueError, StopIteration):
                continue
            raise AssertionError("accepted tampered B45 wall evidence")


B46_CANDIDATES = {
    ("release", "wall"): "b47227ac562edb7aac986aac239d84f3255ffd9fa997fe156326a1c13e42db1d",
    ("release", "trace"): "84f20e60372b8d46538a205ecd70be378207af780c516cbc5776d45ec6962d86",
    ("fast", "wall"): "883fc56a1baf75f169f2ff0bc3308f21631832eb44da64b5c684bd4bf88c5a37",
    ("fast", "trace"): "78e59f958b34671812cb472850dcc7d4104bf7b2592bc47c20078eb4e2ecc30a",
}
B47_CANDIDATES = {
    ("release", "wall"): "3d58d250062a6a4531c902b03087eb29f9ba335be2ebc517967f6477a329ea6d",
    ("release", "trace"): "144c0b5983ed225c289e4c2209d81e77c63a3127a101e8089af945dc59939656",
    ("fast", "wall"): "c1b80fd8b136b46b0bed671205d987863e5f7ac1bf67f8311c233a14faf74987",
    ("fast", "trace"): "7774787715a95f1557c35895170c48f5011fd45f90d0255192e7d70d3e3ea665",
}
B48_CANDIDATES = {
    ("release", "wall"): "96e85f64d3ce60e78382f42f25428ce552293cb203a3799db4e14b92b272303e",
    ("release", "trace"): "a11ea751b6ca0607db0af31640f4cbb195812cc7abdbf3c58f5348a5665c0288",
    ("fast", "wall"): "660575fcf3d17974e89c3f02711c8eda8da41279edf638a18ab5730efa0945e1",
    ("fast", "trace"): "f9ee68a70f168803f111f91843c757349beafd79ae80e727191fce30007edd8b",
}


def check_b46(root, expected_candidates):
    # Matched three-arm qualification (B46 on wtime-aot v0.18.21, B47 on
    # wtime-aot v0.18.25, B48 on wtime-aot v0.18.33) clearing all four B17
    # workloads against both 339768f control and stock, with candidate digests
    # pinned per archive.
    assert len(set(expected_candidates.values())) == 4
    results = score(root)
    assert len(results) == len(CELLS)
    for cell, (release, fast, pairs, stock_ratios, delta, fast_delta) in results.items():
        assert release and fast, (cell, release, fast, pairs, stock_ratios, delta, fast_delta)
        assert pairs >= 5 and max(stock_ratios) <= 0.95 and max(delta) <= 1.0 and max(fast_delta) < 1.05
    for profile in ("release", "fast"):
        wall = root / f"{profile}-wall.txt"
        trace = root / f"{profile}-trace.txt"
        whead = wall.read_text().splitlines()[0].split()
        thead = trace.read_text().splitlines()[0].split()
        assert whead[1] == thead[1] == profile and whead[3] == thead[3] == B46
        assert whead[8] == thead[8] == STOCK and whead[6] != whead[4] and thead[6] != thead[4]
        assert whead[6] == expected_candidates[(profile, "wall")]
        assert thead[6] == expected_candidates[(profile, "trace")]
        groups = summarize(trace, require_driver=True, require_tls=True)
        for arm in ("before", "goose"):
            for cell in CELLS:
                rows = groups[arm, cell]
                assert len(rows) == 3
                for row in rows:
                    assert row["open_hw"] > 0 and row["open_ctr"] == 0 and row["open_tag"] == 0
                    assert row["trust_io"] == 0 and row["trust_read"] >= row["trust_match"] > 0
        for row in groups["goose", ("3B", "reused")]:
            assert 0 < row["ca_stat"] < row["ca_open"] < row["trust_match"] < row["trust_read"]
        for row in groups["goose", ("3B", "fresh")]:
            assert row["setup_total"] > 0 and row["kem"] > 0 and row["ecdh"] > 0
    # Negative controls: tampered stock, mixed fused/split AEAD on either arm,
    # missing TLS timer, wrong control revision, or missing round.
    tdata = (root / "release-trace.txt").read_text()
    wdata = (root / "release-wall.txt").read_text()
    fdata = (root / "fast-wall.txt").read_text()
    with TemporaryDirectory() as work:
        tmp = Path(work)
        bad_trace = tmp / "bad-trace.txt"
        def mix_arm_to_split(text, arm):
            lines = text.splitlines()
            rows = [i for i, line in enumerate(lines) if line.startswith(f"{arm} median_us ")]
            assert len(rows) >= 2
            idx = rows[1]
            row = lines[idx]
            replaced = re.sub(
                r"open_tag=0\.000 open_ctr=0\.000 open_hw=[0-9]+\.[0-9]+",
                "open_tag=0.100 open_ctr=0.100 open_hw=0.000",
                row,
                count=1,
            )
            assert replaced != row
            lines[idx] = replaced
            return "\n".join(lines) + "\n"
        mixed_before = mix_arm_to_split(tdata, "before")
        mixed_goose = mix_arm_to_split(tdata, "goose")
        for bad in (
            tdata.replace(STOCK, "0" * 64, 1),
            tdata.replace("open_ctr=0.000", "open_ctr=1.000", 1),
            tdata.replace("trust_io=0.000", "trust_io=1.000", 1),
            tdata.replace("wipe_keys=", "other=", 1),
            mixed_before,
            mixed_goose,
        ):
            bad_trace.write_text(bad)
            try:
                summarize(bad_trace, require_driver=True, require_tls=True)
            except (AssertionError, KeyError, ValueError):
                continue
            raise AssertionError("accepted tampered B46 trace evidence")
        (tmp / "release-wall.txt").write_text(wdata)
        for bad in (
            fdata.replace(STOCK, "0" * 64, 1),
            fdata.replace(B46, B45, 1),
            fdata.split("round=6")[0],
        ):
            (tmp / "fast-wall.txt").write_text(bad)
            try:
                score(tmp)
            except (AssertionError, KeyError, ValueError, StopIteration):
                continue
            raise AssertionError("accepted tampered B46 wall evidence")


def check_combined_trial(root):
    # Keep both pinned runs, including the failed second-CPU guard.
    import xml.etree.ElementTree as ET

    builds = {}
    points = {"fresh": [], "reused": []}
    for path in (root, root/"repeat"):
        results = score(path)
        assert all(not release and pairs == 0 for release, _, pairs, *_ in results.values())
        if path == root:
            assert all(fast and max(delta) < 1.05 for _, fast, _, _, delta, _ in results.values())
        else:
            assert results["64KiB", "reused"][4][1] > 1.15
            assert not results["3B", "reused"][1]
        for profile in ("release", "fast"):
            trace = path/f"{profile}-trace.txt"
            wall = path/f"{profile}-wall.txt"
            for source in (trace, wall):
                head = source.read_text().splitlines()[0]
                assert head == builds.setdefault(source.name, head)
            assert wall.read_text().splitlines()[0].split()[3] == B19
            groups = summarize(trace, require_work=True)
            for cell in CELLS:
                rows = groups["goose", cell]
                assert len(rows) == 3
                for row in rows:
                    assert (row["combined_p50"] > row["stock_p50"]) == (cell != ("3B", "reused"))
        _, samples = read((path/"release-wall.txt").read_text().splitlines())
        for size in ("3B", "64KiB"):
            cell = size, "fresh"
            assert compare(samples[cell, "goose"], samples[cell, "before"])[0] == 6
        for mode, series in points.items():
            for arm in ARMS:
                rows = samples[("64KiB", mode), arm]
                series.append(tuple(median(row[i] for row in rows) for i in (1, 2)))

    for mode, series in points.items():
        chart = ET.parse(root/f"64k-{mode}.svg")
        assert chart.findtext("{*}title") and chart.findtext("{*}desc")
        bars = chart.findall('.//{*}rect[@x="243"]')
        dots = chart.findall('.//{*}circle[@r="5.5"]')
        scale = 454 / (100 if mode == "fresh" else 20)
        labels = {node.text for node in chart.findall('.//{*}text')}
        for (mid, tail), bar, dot in zip(series, bars, dots, strict=True):
            assert f"{mid:.4f}" in labels and f"{tail:.4f}" in labels
            assert abs(float(bar.get("width")) - mid*scale) < 0.00051
            assert abs(float(dot.get("cx")) - 243 - tail*scale) < 0.00051


def check():
    check_handshake()
    check_work()
    check_driver()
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

    # B22 changes only the candidate toolchain with either verifier.
    # B23 combines the public verifier with the B21 setup trial under
    # primary pins. Check each trace beside its uninstrumented run.
    pinned = {}
    for trial, directories in (("b22", ("b20", "p256")), ("b23", ("cpu0", "cpu3"))):
        root = evidence.parent / trial
        ticks = iter((root/"scheduling.txt").read_text().splitlines())
        for directory in directories:
            base = B20 if directory == "b20" else B19
            for profile in ("release", "fast"):
                for kind in ("wall", "trace"):
                    name = f"{directory}/{profile}-{kind}"
                    assert next(ticks) == name
                    begin, end = next(ticks).split(), next(ticks).split()
                    cpu = directory if trial == "b23" else "cpu3"
                    assert begin[0] == end[0] == cpu and len(begin) == len(end) == 11
                    assert int(end[8]) > int(begin[8])
                    file = root/(name+".txt")
                    lines = file.read_text().splitlines()
                    info = lines[0].split()
                    assert info[1] == profile and info[3] == base
                    assert info[8] == pinned.setdefault("curl", info[8])
                    assert info[6] != info[4]
                    if trial == "b23":
                        assert info[6] == pinned.setdefault((kind, profile), info[6])
                    if kind == "trace":
                        groups = summarize(file)
                        assert len(groups) == 8 and all(len(g) == 3 for g in groups.values())
                        continue
                    _, rows = read(lines)
                    guard = True
                    for cell in CELLS:
                        prior, candidate, stock = (rows[cell, key] for key in ARMS)
                        _, ratio = compare(candidate, prior)
                        guard &= max(ratio) < 1.05
                        assert compare(candidate, stock)[0] == 0
                        if base == B19 and cell[1] == "fresh":
                            assert max(ratio) < 0.65
                        if trial == "b23" and cell == ("3B", "reused"):
                            if profile == "release":
                                assert ratio[0] < 0.81
                            else:
                                assert max(ratio) > 1.10
                    assert guard == (trial == "b23" and profile == "release")
        assert not list(ticks)

    # Only the serial isolation regression shipped from the B25 trial.
    root = evidence.parent / "b25"
    for profile in ("release", "fast"):
        groups = summarize(root / (profile + "-trace.txt"))
        for arm in ("before", "goose"):
            samples = groups[arm, ("3B", "reused")]
            reset = median(row["http_reset"] for row in samples)
            assert reset > 10 if arm == "before" else 0 < reset < 1
        lines = (root / (profile + "-wall.txt")).read_text().splitlines()
        assert lines[0].split()[3] == B20
        mode, rows = read(lines)
        assert mode == profile
        for cell in CELLS:
            baseline, candidate, stock = (rows[cell, key] for key in ARMS)
            count, ratios = compare(candidate, baseline)
            assert compare(candidate, stock)[0] == 0
            assert (max(ratios) >= 1.05) == (profile == "release" and cell[0] == "64KiB")
            if profile == "release" and cell == ("3B", "reused"):
                assert count == 5 and ratios[0] < 0.76 and ratios[1] < 0.67

    # A faster hybrid offer alone is insufficient. Verify the same
    # handshakes and stock identity, then score each matched trial.
    root = evidence.parent / "b26"
    for arm, control in (("b20", B20), ("p256", B19)):
        for profile in ("release", "fast"):
            trace = root / arm / (profile + "-trace.txt")
            lines = (root / arm / (profile + "-wall.txt")).read_text().splitlines()
            for header in (trace.read_text().splitlines()[0], lines[0]):
                fields = header.split()
                assert fields[1] == profile and fields[3] == control
                assert fields[8] == pinned["curl"]
            groups = summarize(trace)
            for (_, cell), samples in groups.items():
                for sample in samples:
                    assert (sample["kem"] > 0) == (sample["ecdh"] > 0) == (cell[1] == "fresh")
            sample = ("3B", "fresh")
            kem = [median(r["kem"] for r in groups[key, sample]) for key in ("before", "goose")]
            assert kem[1] < kem[0] / 2
            mode, rows = read(lines)
            assert mode == profile
            guard = True
            for cell in CELLS:
                baseline, candidate, stock = (rows[cell, key] for key in ARMS)
                count, ratios = compare(candidate, baseline)
                assert compare(candidate, stock)[0] == 0
                guard &= max(ratios) < 1.05
                if arm == "p256" and cell[1] == "fresh":
                    assert count == 6 and max(ratios) < 0.63
                if profile == "release" and cell == ("64KiB", "reused"):
                    assert ratios[1] >= 1.05
            assert guard == (arm == "p256" and profile == "fast")

    trial = evidence.parent / "b29"
    for profile in ("release", "fast"):
        lines = (trial/f"{profile}-wall.txt").read_text().splitlines()
        assert lines[0].split()[3] == B20
        mode, results = read(lines)
        assert mode == profile
        source = trial/f"{profile}-trace.txt"
        data = source.read_text()
        assert data.splitlines()[0].split()[3] == B20
        assert data.splitlines()[0].split()[8] == lines[0].split()[8]
        groups = summarize(source, require_work=True)
        for cell in CELLS:
            baseline, candidate, stock = (results[cell, arm] for arm in ARMS)
            count, ratios = compare(candidate, baseline)
            if cell == ("3B", "reused"):
                assert count >= 4 and max(ratios) < 0.9
            if cell == ("3B", "fresh"):
                assert ratios[1] > 1.05
            assert compare(candidate, stock)[0] == 0
            for arm in ("before", "goose"):
                # Diagnostics are independent of the six-round decision.
                for row in groups[arm,cell]:
                    assert (row["combined_p50"] > row["stock_p50"]) == (cell != ("3B", "reused"))
        with TemporaryDirectory() as work:
            path = Path(work)/"broken.txt"
            for bad in (data.replace(" work_us ", " missing ", 1),
                        data.replace("work_us", "missing"),
                        data + "ignored work_us extra=0.001\n",
                        data.replace("verify_p50=0.000", "verify_p50=1.000", 1),
                        data.replace("record_p50=", "combined_p50=", 1),
                        data.replace("combined_p95=", "combined_p95=9999999", 1)):
                assert bad != data
                path.write_text(bad)
                try:
                    summarize(path, require_work=True)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted inconsistent same-request work evidence")

    check_b46(evidence.parent / "b48", B48_CANDIDATES)
    check_b46(evidence.parent / "b47", B47_CANDIDATES)
    check_b46(evidence.parent / "b46", B46_CANDIDATES)
    # Cross-archive substitution negative controls: B46, B47 and B48 candidate
    # digests must not be interchangeable (neither wholesale nor per-file).
    for wrong_dir, expected in (
        (evidence.parent / "b46", B47_CANDIDATES),
        (evidence.parent / "b47", B46_CANDIDATES),
        (evidence.parent / "b47", B48_CANDIDATES),
        (evidence.parent / "b48", B47_CANDIDATES),
    ):
        try:
            check_b46(wrong_dir, expected)
        except AssertionError:
            pass
        else:
            raise AssertionError("accepted cross-archive B46/B47/B48 substitution")
    with TemporaryDirectory() as work:
        tmp = Path(work)
        for src_dir, dst_dir, expected in (
            ("b46", "b47", B47_CANDIDATES),
            ("b47", "b48", B48_CANDIDATES),
        ):
            for name in ("release-wall.txt", "release-trace.txt", "fast-wall.txt", "fast-trace.txt"):
                for src in ("release-wall.txt", "release-trace.txt", "fast-wall.txt", "fast-trace.txt"):
                    (tmp / src).write_text((evidence.parent / dst_dir / src).read_text())
                (tmp / name).write_text((evidence.parent / src_dir / name).read_text())
                try:
                    check_b46(tmp, expected)
                except AssertionError:
                    continue
                raise AssertionError(f"accepted single-file {src_dir}->{dst_dir} substitution for {name}")
    check_b45(evidence.parent / "b45")
    check_combined_trial(evidence.parent / "b43")

    trial = evidence.parent / "b42"
    outcomes = score(trial)
    assert all(not release and pairs == 0 for release, _, pairs, *_ in outcomes.values())
    assert outcomes[("3B", "reused")][4][0] > 1.11
    assert not outcomes[("64KiB", "fresh")][1]
    for profile in ("release", "fast"):
        lines = (trial/f"isolated-{profile}.txt").read_text().splitlines()
        assert len(lines) == 15
        assert lines[2] == "source 222073 e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7"
        spans = {"current": [], "trial": []}
        for index, line in enumerate(lines[3:]):
            metric, name, number, arm, elapsed, *samples = line.split()
            assert metric == "ns" and name == profile and int(number) == index//2+1
            assert arm == ("current", "trial", "trial", "current")[index % 4]
            values = list(map(int, samples))
            assert len(values) == 10 and min(values) > 0 and median(values) == float(elapsed)
            spans[arm].append(float(elapsed))
        assert median(spans["trial"]) < 0.7 * median(spans["current"])
        summarize(trial/f"{profile}-trace.txt", require_driver=True)

    trial = evidence.parent / "b41"
    outcomes = score(trial)
    assert all(not release and fast and pairs == 0 for release, fast, pairs, *_ in outcomes.values())
    assert outcomes[("3B", "fresh")][4][1] > 1.13
    assert outcomes[("64KiB", "fresh")][4][0] > 1.06
    checks = (trial/"checks.txt").read_text().splitlines()
    for profile in ("release", "fast"):
        head = (trial/f"{profile}-wall.txt").read_text().splitlines()[0].split()
        assert head[3] == B20
        workers = [line.split()[2:] for line in checks if line.startswith(f"WORKER {profile} ")]
        vectors = [line.split()[3:] for line in checks if line.startswith(f"PASS vectors {profile} ")]
        for rows in (workers, vectors):
            assert [r[0] for r in rows] == ["selected", "inline", "bundled", "both"]
            assert rows[0][1:] == rows[2][1:] and rows[1][1:] == rows[3][1:]
            assert rows[0][2] != rows[1][2]
        assert [row[2] for row in workers[:2]] == [head[4], head[6]]
        for mode in ("selected", "inline"):
            assert sum(line.startswith(f"PASS worker {profile} {mode} ") for line in checks) == 1

    trial = evidence.parent / "b40"
    outcomes = score(trial)
    assert all(not release and not fast and pairs == 0 for release, fast, pairs, *_ in outcomes.values())
    assert all(row[5][0] > 2 for row in outcomes.values())
    assert outcomes[("3B", "reused")][4][0] > 1.21
    assert all(outcomes[(size, "fresh")][4][1] > 1.05 for size in ("3B", "64KiB"))

    trial = evidence.parent / "b39"
    for profile in ("release", "fast"):
        path = trial/f"{profile}-trace.txt"
        text = path.read_text()
        assert text.splitlines()[0].split()[1] == profile
        for source in (path, trial/"repeat"/path.name):
            assert source.read_text().splitlines()[0] == text.splitlines()[0]
            groups = summarize(source, require_tls=True)
            for cell in CELLS:
                for row in groups["goose", cell]:
                    assert (row["setup_total"] > row["stock_p50"]) == (cell[1] == "fresh")
                    assert (row["combined_p50"] > row["stock_p50"]) == (cell != ("3B", "reused"))
        with TemporaryDirectory() as work:
            bad = Path(work)/"broken.txt"
            for old, new in (("goose tls_us", "before tls_us"), ("wipe_keys=", "other="),
                             ("app_keys=0.000", "app_keys=1.000"), ("hs_keys=", "hs_keys=inf"),
                             ("read_app=", "read_app=1 read_app="), ("remaining=", "remaining=-")):
                assert old in text
                bad.write_text(text.replace(old, new, 1))
                try:
                    summarize(bad, require_tls=True)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted incomplete or mismatched TLS cost data")
            try:
                summarize(evidence.parent/"b35"/path.name, require_tls=True)
            except AssertionError:
                pass
            else:
                raise AssertionError("accepted missing setup timers")

    trial = evidence.parent / "b38"
    outcomes = score(trial)
    assert all(not release and pairs == 0 for release, _, pairs, *_ in outcomes.values())
    assert outcomes[("3B", "reused")][5][1] > 1.21
    for profile in ("release", "fast"):
        lines = (trial/f"{profile}-wall.txt").read_text().splitlines()
        assert lines[0].split()[3] == B19
        _, results = read(lines)
        path = trial/f"{profile}-trace.txt"
        header = path.read_text().splitlines()[0].split()
        assert header[1] == profile and header[3] == B19 and header[-1] == STOCK
        groups = summarize(path, require_work=True)
        for cell in CELLS:
            if cell[1] == "fresh":
                both, ratios = compare(results[cell, "goose"], results[cell, "before"])
                assert both == 6 and max(ratios) < 0.60
            for row in groups["goose", cell]:
                assert (row["combined_p50"] > row["stock_p50"]) == (cell != ("3B", "reused"))
                if profile == "release":
                    assert row["rest_p50"] > row["stock_p50"]

    trial = evidence.parent / "b37"
    outcomes = score(trial)
    assert all(not release and pairs == 0 for release, _, pairs, *_ in outcomes.values())
    assert outcomes[("3B", "reused")][4][1] > 1.17
    assert not outcomes[("64KiB", "reused")][1]
    for profile in ("release", "fast"):
        groups = summarize(trial/f"{profile}-trace.txt", require_driver=True)
        for row in groups["goose", ("3B", "reused")]:
            assert 0 < row["ca_stat"] < row["ca_open"] < row["trust_match"] < row["trust_read"]

    trial = evidence.parent / "b35"
    for profile in ("release", "fast"):
        path = trial/f"{profile}-trace.txt"
        groups = summarize(path, require_driver=True)
        for cell in CELLS:
            for row in groups["goose",cell]:
                assert (row["combined_p50"] > row["stock_p50"]) == (cell != ("3B", "reused"))
                assert row["trust_read"] >= row["trust_match"] > 0
        data = path.read_text()
        with TemporaryDirectory() as work:
            bad = Path(work)/"broken.txt"
            for old, new in (("goose driver_us", "before driver_us"), ("worker_total=", "duration="),
                             ("pump_other=", "pump_other=-"), ("ca_stat=", "ca_stat=inf"),
                             ("outside=", "outside=1 outside="), (STOCK, "0"*64)):
                assert old in data
                bad.write_text(data.replace(old, new, 1))
                try:
                    summarize(bad, require_driver=True)
                except (AssertionError, KeyError, ValueError):
                    continue
                raise AssertionError("accepted incomplete or mismatched driver evidence")

    trial = evidence.parent / "b33"
    calibration = trial/"aa"
    outcomes = score(trial)
    assert all(not release and pairs == 0 for release, _, pairs, *_ in outcomes.values())
    assert outcomes[("64KiB", "fresh")][4][1] > 1.17
    assert not outcomes[("64KiB", "reused")][1]
    for profile in ("release", "fast"):
        lines = (calibration/f"{profile}-wall.txt").read_text().splitlines()
        name, result = read(lines)
        assert name == profile
        _, _, _, revision, control, _, candidate, _, stock = lines[0].split()
        assert revision == B20 and control == candidate and stock == STOCK
        # Even two identical builds show differences beyond the guard.
        assert any(compare(result[cell, "goose"], result[cell, "before"])[1][1] > 1.05
                   for cell in CELLS)
        groups = summarize(trial/f"{profile}-trace.txt", require_work=True)
        for arm in ("before", "goose"):
            assert len(groups[arm, ("3B", "reused")]) == 3
        assert median(r["socket_setup"] for r in groups["goose", ("3B", "reused")]) < 3
    try:
        score(calibration)
    except AssertionError:
        pass
    else:
        raise AssertionError("an identical-build calibration is not a candidate")

    trial = evidence.parent / "b31"
    assert pinned["curl"] == STOCK
    outcomes = score(trial)
    for cell in CELLS:
        release, fast, pairs, stock, delta, fast_delta = outcomes[cell]
        assert not release and pairs == 0 and min(stock) > 1
        assert max(delta) < 1.05
        assert fast == (cell[1] == "fresh")
        if fast:
            assert max(delta) < 0.74 and max(fast_delta) < 0.76
    for profile in ("release", "fast"):
        lines = (trial/f"{profile}-wall.txt").read_text().splitlines()
        assert lines[0].split()[3] == B19
        trace = trial/f"{profile}-trace.txt"
        info = trace.read_text().splitlines()[0].split()
        assert info[1] == profile and info[3] == B19 and info[8] == STOCK
        for (arm, cell), rows in summarize(trace, require_work=True).items():
            for sample in rows:
                assert (sample["verify_p50"] > 0) == (cell[1] == "fresh")
                if arm == "goose":
                    assert (sample["ca_joint_mul"] > 0) == (sample["cv_joint_mul"] > 0) == (cell[1] == "fresh")
    with TemporaryDirectory() as work:
        root = Path(work)
        release = (trial/"release-wall.txt").read_text()
        fast = (trial/"fast-wall.txt").read_text()
        (root/"release-wall.txt").write_text(release)
        fields = fast.splitlines()[0].split()
        for bad in (release, fast.replace(STOCK, "0"*64, 1),
                    fast.replace("p95=", "p95=" + "9"*400, 1),
                    fast.replace(B19, B20, 1), fast.replace(fields[6], fields[4], 1),
                    fast.replace(fields[6], release.splitlines()[0].split()[6], 1),
                    fast.split("round=6")[0], (trial/"fast-trace.txt").read_text()):
            (root/"fast-wall.txt").write_text(bad)
            try:
                score(root)
            except (AssertionError, KeyError, ValueError, StopIteration):
                continue
            raise AssertionError("accepted incompatible controls, stock, profiles or samples")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    check()
