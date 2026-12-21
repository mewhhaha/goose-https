"""Summarize paired --costs without pooling wall-clock runs."""
from pathlib import Path
import math
import re
from statistics import median
import sys

from b17 import B18, B19, B20, B45, B46, B47, BUILDS, CELLS, STOCK
from instrument import DRIVER
import handshake_costs

# Subtract disjoint children per request. A parent and its children
# must never be added as independent costs. All inputs are in ns.
RESIDUALS = {
    "dispatch": ("policy", "trust_read", "configure", "content_setup", "drive", "to_reply"),
    "trust_read": ("ca_directory", "ca_open", "ca_close_dir", "ca_stat", "trust_match"),
    "configure": ("again_total", "start"),
    "drive": ("pump",),
    "pump": ("poll_setup", "poll", "io", "socket_setup", "body_feed", "handshake_feed", "content"),
}
DRIVER_KEYS = DRIVER + ("seal", "handshake_feed", "outside") + tuple(k+"_other" for k in RESIDUALS)


def driver_summary(rows, wall_ms, keep):
    samples = []
    for row, elapsed in zip(rows, wall_ms, strict=True):
        assert min(row[k] for k in DRIVER if k != "again_total") > 0
        assert (row["again_total"] > 0) == keep == (row["start"] == 0)
        assert row["worker_total"] == row["command"] + row["dispatch"] + row["emit"]
        sample = dict(row, outside=round(elapsed * 1_000_000) - row["worker_total"])
        for parent, children in RESIDUALS.items():
            sample[parent+"_other"] = row[parent] - sum(row[k] for k in children)
        assert min(sample[k] for k in DRIVER_KEYS) >= 0
        samples.append(sample)
    assert samples
    return [f"{k}={median(s[k] for s in samples)/1000:.3f}" for k in DRIVER_KEYS]


def read_driver(line, cell):
    fields = line.split()[2:]
    assert len(fields) == len(DRIVER_KEYS)
    values = {k:float(v) for k,v in (f.split("=") for f in fields)}
    assert tuple(values) == DRIVER_KEYS and all(0 <= v < math.inf for v in values.values())
    assert all(values[k] > 0 for k in DRIVER if k != "again_total")
    assert (values["again_total"] > 0) == (cell[1] == "reused")
    assert (values["handshake_feed"] > 0) == (cell[1] == "fresh")
    assert values["seal"] > 0 and values["worker_total"] >= values["dispatch"]
    return values


def work_summary(rows, wall_ms):
    """Combine disjoint call sites on the same exchange before taking quantiles."""
    samples = []
    for row, elapsed in zip(rows, wall_ms, strict=True):
        # Both verifications run after opening their records. Never add
        # nested curve, AES counter, tag, or allocation clocks a second time.
        signatures = row["chain_sig"] + row["cert_verify"]
        records = row["seal"] + row["open_aead"]
        core = signatures + records
        wall = round(elapsed * 1_000_000)
        assert wall >= core > 0 and min(row["seal"], row["open_aead"]) > 0
        assert row["ca_checks"] == row["cv_checks"] in (0, 1)
        assert (row["chain_sig"] > 0) == (row["cert_verify"] > 0) == bool(row["ca_checks"])
        samples.append((signatures, records, core, wall-core))
    assert samples
    result = []
    for key, values in zip(("verify", "record", "combined", "rest"), zip(*samples), strict=True):
        result.append(f"{key}_p50={median(values)/1000:.3f}")
        result.append(f"{key}_p95={sorted(values)[math.ceil(.95*len(values))-1]/1000:.3f}")
    return result


def read_work(entry, fresh, arm, worker, stock):
    """Check optional same-request summaries against six-sample trace clocks."""
    values = {}
    fields = entry.split()
    assert fields[:2] == [arm, "work_us"] and len(fields) == 10
    for field in fields[2:]:
        key, value = field.split("=")
        assert key not in values and re.fullmatch(r"[0-9]+[.][0-9]{3}", value)
        values[key] = float(value)
        assert math.isfinite(values[key])
    for key in ("verify", "record", "combined", "rest"):
        assert values[key+"_p50"] <= values[key+"_p95"]
    for scale, label in (("p50", "median"), ("p95", "p95")):
        for name, line in (("worker", worker), ("stock", stock)):
            match = re.search(rf" {label}=([0-9]+[.][0-9]{{3}})ms ", line)
            assert match
            values[name+"_"+scale] = float(match[1]) * 1000
            assert 0 < values[name+"_"+scale] < math.inf
        verify, records, core, other, wall = (values[key+"_"+scale] for key in
                                              ("verify", "record", "combined", "rest", "worker"))
        assert (verify > 0) == fresh and records > 0
        # The worker wall clock is printed in ms with three decimals.
        assert max(verify, records) <= core and max(core, other) <= wall + 0.501
        if not fresh:
            assert records == core
        if scale == "p95":
            # With n=6 this is each series' maximum. These inequalities
            # need not hold for a sum of the separately measured medians.
            assert core <= verify + records + 0.002
            assert wall <= core + other + 0.502
    return values


def summarize(path, *, require_work=False, require_driver=False, require_tls=False):
    lines = path.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("profile "))
    _, profile, ref, commit, digest, candidate, worker_sha, stock, curl_sha = lines[start].split()
    hashes = BUILDS[commit]
    assert (ref, digest, candidate, stock) == ("control", hashes[profile, True], "candidate", "curl")
    assert all(re.fullmatch("[0-9a-f]{64}", v) for v in (worker_sha, curl_sha))
    work = any(re.match(r"^\S+ work_us ", line) for line in lines[start:])
    driver = any(re.match(r"^\S+ driver_us ", line) for line in lines[start:])
    assert work or not (require_work or driver)
    tls = any(re.match(r"^\S+ tls_us ", line) for line in lines[start:])
    assert tls or not require_tls
    assert driver or not (require_driver or tls)
    if driver:
        assert commit in (B20, B45, B46, B47) and curl_sha == STOCK
    groups = {(arm, cell): [] for arm in ("before", "goose") for cell in CELLS}
    blocks = [i for i in range(start+1, len(lines)) if lines[i].startswith("round=")]
    assert len(blocks) == 3
    candidate_schema = None
    aead_modes = {}
    for rnd, (begin, end) in enumerate(zip(blocks, blocks[1:] + [len(lines)], strict=True), 1):
        assert lines[begin] == f"round={rnd} published=True instrumented=True borrow=False"
        group = lines[begin+1:end]
        if work:
            assert sum(bool(re.match(r"^\S+ work_us ", line)) for line in group) == 2 * len(CELLS)
        walls = {}
        for arm in ("before", "goose", "curl"):
            entries = [line for line in group if line.startswith((arm+" fresh ", arm+" reused "))]
            assert len(entries) == 4
            for line, (size, mode) in zip(entries, CELLS, strict=True):
                walls[arm, (size, mode)] = line
                count = 7 if mode == "fresh" else 1
                assert line.startswith(f"{arm} {mode} {size} n=6 handshakes_including_warmup={count} ")
                assert f" records={1 if size == '3B' else 5} " in line
        for arm in ("before", "goose"):
            counts = [line for line in group if line.startswith(arm+" counts ")]
            entries = [line for line in group if line.startswith(arm+" median_us ")]
            for cline, mline, cell in zip(counts, entries, CELLS, strict=True):
                size, mode = cell
                count = {k:float(v) for k,v in (field.split("=") for field in cline.split()[2:])}
                row = {k:float(v) for k,v in (field.split("=") for field in mline.split()[2:])}
                assert count["ca_checks"] == count["cv_checks"] == int(mode == "fresh")
                # Bind expected schema and AEAD mode once per arm across the report
                # so mixed historical/current or mixed fused/split rows are rejected.
                has_hw = "open_hw" in row
                if arm == "before":
                    current_schema = commit in (B45, B46, B47)
                    assert has_hw == current_schema
                else:
                    if commit in (B45, B46, B47):
                        assert has_hw
                    if candidate_schema is None:
                        candidate_schema = has_hw
                    else:
                        assert has_hw == candidate_schema
                    current_schema = candidate_schema
                expected_parses = (2 if current_schema else 5) * int(mode == "fresh")
                assert count["cert_parses"] == expected_parses
                assert count["app_records"] == (1 if size == "3B" else 5)
                assert count["body_bytes"] == (3 if size == "3B" else 65536)
                assert all(math.isfinite(v) and v >= 0 for v in row.values())
                assert row["trust_read"] > 0 and row["open_aead"] > 0
                assert (row["chain_sig"] > 0) == (row["cert_verify"] > 0) == (cell[1] == "fresh")
                if commit in (B18, B19, B20, B45, B46, B47):
                    # B19 and newer check all bytes without a second PEM.
                    assert row["trust_match"] > 0
                    if arm == "goose" or commit in (B19, B20, B45, B46, B47):
                        assert row["trust_io"] == row["trust_fill"] == 0
                    else:
                        assert min(row["trust_io"], row["trust_fill"]) > 0
                if commit == B19:
                    suffixes = ("joint_mul",) if arm == "goose" else ("generator_mul", "peer_mul")
                    for phase in ("ca", "cv"):
                        for suffix in suffixes:
                            assert (row[phase+"_"+suffix] > 0) == (cell[1] == "fresh")
                if current_schema:
                    fused = 0 < row["open_hw"] <= row["open_aead"] and row["open_tag"] == 0 and row["open_ctr"] == 0
                    split = row["open_hw"] == 0 and 0 < row["open_tag"] <= row["open_aead"] and 0 < row["open_ctr"] <= row["open_aead"]
                    assert fused or split
                    row_mode = "fused" if fused else "split"
                    if arm not in aead_modes:
                        aead_modes[arm] = row_mode
                    else:
                        assert row_mode == aead_modes[arm]
                elif arm == "goose" or commit in (B18, B19, B20):
                    # Component medians need not sum to the median total.
                    assert 0 < row["open_tag"] <= row["open_aead"]
                    assert 0 < row["open_ctr"] <= row["open_aead"]
                row["setup"] = row["content_setup"] + row["reader_setup"]
                groups[arm,cell].append(row)
            if work:
                spans = [line for line in group if line.startswith(arm+" work_us ")]
                for entry, cell in zip(spans, CELLS, strict=True):
                    values = read_work(entry, cell[1] == "fresh", arm, walls[arm,cell], walls["curl",cell])
                    groups[arm,cell][-1].update(values)
        if driver:
            entries = [line for line in group if re.match(r"^\S+ driver_us ", line)]
            for line, cell in zip(entries, CELLS, strict=True):
                assert line.startswith("goose driver_us ")
                row = groups["goose",cell][-1]
                row.update(read_driver(line, cell))
                assert row["worker_total"] <= row["worker_p50"] + 0.501
                for parent, children in RESIDUALS.items():
                    assert max(row[k] for k in children) <= row[parent]
        if tls:
            entries = [line for line in group if re.match(r"^\S+ tls_us ", line)]
            for line, cell in zip(entries, CELLS, strict=True):
                assert line.startswith("goose tls_us ")
                row = groups["goose",cell][-1]
                row.update(handshake_costs.read(line, row, cell[1] == "fresh"))
        assert sum(line.startswith("open_aead before-minus-goose ") for line in group) == 4
    return groups


def report(path):
    groups = summarize(path)
    print(path, "median of round medians, microseconds")
    for cell in CELLS:
        for arm in ("before", "goose"):
            samples = groups[arm, cell]
            keys = ("trust_read", "trust_io", "trust_match", "setup", "chain_sig",
                    "cert_verify", "open_aead", "framing", "poll", "io")
            if "worker_total" in samples[0]:
                keys += DRIVER_KEYS
            if "setup_total" in samples[0]:
                keys += tuple(k for k in handshake_costs.DETAIL if k not in keys)
            if "ca_joint_mul" in samples[0]:
                keys += ("ca_joint_mul", "cv_joint_mul")
            if "open_hw" in samples[0]:
                keys += ("open_hw",)
            if "open_tag" in samples[0]:
                keys += ("open_tag", "open_ctr")
            if "combined_p50" in samples[0]:
                keys += tuple(k+"_"+q for k in ("verify", "record", "combined", "rest", "worker", "stock")
                              for q in ("p50", "p95"))
            print(*cell, arm, *(f"{k}={median(s[k] for s in samples):.3f}" for k in keys))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) < 2:
        raise SystemExit("python3 -B tests/dd/hotspots.py TRACE_LOG ... (assertions required)")
    for file in sys.argv[1:]:
        report(Path(file))
