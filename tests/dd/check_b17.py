"""Protect the latency decision from incomplete or instrumented input."""
from pathlib import Path
from b17 import read, compare


def check():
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


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    check()
