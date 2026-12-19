"""Summarize paired --costs without pooling wall-clock runs."""
from pathlib import Path
import math
import re
from statistics import median
import sys

from b17 import B18, B19, B20, BUILDS, CELLS


def summarize(path):
    lines = path.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("profile "))
    _, profile, ref, commit, digest, candidate, worker_sha, stock, curl_sha = lines[start].split()
    hashes = BUILDS[commit]
    assert (ref, digest, candidate, stock) == ("control", hashes[profile, True], "candidate", "curl")
    assert all(re.fullmatch("[0-9a-f]{64}", v) for v in (worker_sha, curl_sha))
    groups = {(arm, cell): [] for arm in ("before", "goose") for cell in CELLS}
    blocks = [i for i in range(start+1, len(lines)) if lines[i].startswith("round=")]
    assert len(blocks) == 3
    for rnd, (begin, end) in enumerate(zip(blocks, blocks[1:] + [len(lines)], strict=True), 1):
        assert lines[begin] == f"round={rnd} published=True instrumented=True borrow=False"
        group = lines[begin+1:end]
        for arm in ("before", "goose", "curl"):
            entries = [line for line in group if line.startswith((arm+" fresh ", arm+" reused "))]
            assert len(entries) == 4
            for line, (size, mode) in zip(entries, CELLS, strict=True):
                count = 7 if mode == "fresh" else 1
                assert line.startswith(f"{arm} {mode} {size} n=6 handshakes_including_warmup={count} ")
                assert f" records={1 if size == '3B' else 5} " in line
        for arm in ("before", "goose"):
            counts = [line for line in group if line.startswith(arm+" counts ")]
            for line, (size, mode) in zip(counts, CELLS, strict=True):
                count = {k:float(v) for k,v in (field.split("=") for field in line.split()[2:])}
                assert count["ca_checks"] == count["cv_checks"] == int(mode == "fresh")
                assert count["cert_parses"] == 5 * int(mode == "fresh")
                assert count["app_records"] == (1 if size == "3B" else 5)
                assert count["body_bytes"] == (3 if size == "3B" else 65536)
            entries = [line for line in group if line.startswith(arm+" median_us ")]
            for line, cell in zip(entries, CELLS, strict=True):
                row = {k:float(v) for k,v in (field.split("=") for field in line.split()[2:])}
                assert all(math.isfinite(v) and v >= 0 for v in row.values())
                assert row["trust_read"] > 0 and row["open_aead"] > 0
                assert (row["chain_sig"] > 0) == (row["cert_verify"] > 0) == (cell[1] == "fresh")
                if commit in (B18, B19, B20):
                    # B19 and newer check all bytes without a second PEM.
                    assert row["trust_match"] > 0
                    if arm == "goose" or commit in (B19, B20):
                        assert row["trust_io"] == row["trust_fill"] == 0
                    else:
                        assert min(row["trust_io"], row["trust_fill"]) > 0
                if commit == B19:
                    suffixes = ("joint_mul",) if arm == "goose" else ("generator_mul", "peer_mul")
                    for phase in ("ca", "cv"):
                        for suffix in suffixes:
                            assert (row[phase+"_"+suffix] > 0) == (cell[1] == "fresh")
                if arm == "goose" or commit in (B18, B19, B20):
                    # Component medians need not sum to the median total.
                    assert 0 < row["open_tag"] <= row["open_aead"]
                    assert 0 < row["open_ctr"] <= row["open_aead"]
                row["setup"] = row["content_setup"] + row["reader_setup"]
                groups[arm,cell].append(row)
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
            if "ca_joint_mul" in samples[0]:
                keys += ("ca_joint_mul", "cv_joint_mul")
            if "open_tag" in samples[0]:
                keys += ("open_tag", "open_ctr")
            print(*cell, arm, *(f"{k}={median(s[k] for s in samples):.3f}" for k in keys))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) < 2:
        raise SystemExit("python3 -B tests/dd/hotspots.py TRACE_LOG ... (assertions required)")
    for file in sys.argv[1:]:
        report(Path(file))
