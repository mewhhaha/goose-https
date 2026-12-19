"""Validate the public provider screen. Report the two Goose arms and stock in microseconds."""
from itertools import permutations
from pathlib import Path
import re
from statistics import median
import sys


def report(path):
    raw = iter(path.read_text().splitlines())
    header = next(row for row in raw if row.startswith("screen "))
    _, profile, label, module = header.split()
    assert label == "module" and profile in ("release", "fast") and re.fullmatch("[a-f0-9]{64}", module)
    base = Path(__file__).parent.parent / "b24" / (profile + ".txt")
    lines = list(raw)
    builds = [line for line in lines if line.startswith("elf ")]
    hashes = {line.split()[1]: line.split()[2] for line in builds}
    assert len(hashes) == len(builds)
    assert all(re.fullmatch("elf [a-z0-9-]+ [0-9a-f]{64} bytes [1-9][0-9]*", s) for s in builds)
    assert hashes["worker"] == base.read_text().splitlines()[0].split()[2]
    name = "trained" if "trained-0" in hashes else "small"
    if name == "trained":
        assert all(m + "-" + str(i) in hashes for m in ["trained", "record"] for i in range(3))
        sizes = [r.split() for r in lines if r.startswith("profile_bytes ")]
        assert [int(r[1]) for r in sizes] == list(range(3))
        assert all(0 < int(r[2]) <= 64*1024*1024 for r in sizes)
        assert lines[-1] == "size_identical False"
    assert hashes["small"] != hashes["worker"]
    rows = iter(s for s in lines if s.startswith("timing "))
    arms = ["current", name, "stock"]
    for mode, op in enumerate(("record", "verify091", "verify095")):
        data = {arm: [] for arm in arms}
        for n, order in enumerate(permutations(arms), 1):
            for arm in order:
                row = next(rows)
                m = re.fullmatch(rf"timing {mode} {n} {arm} first_ns=[1-9][0-9]* n=24 "
                                 r"p50_ns=([1-9][0-9]*\.[05]) p95_ns=([1-9][0-9]*)", row)
                assert m and 0 < float(m[1]) <= float(m[2])
                data[arm].append((float(m[1]), float(m[2])))
        summary = [[median(x)/1000 for x in zip(*v, strict=True)] for v in data.values()]
        wins = sum(a < c and b < d for (a, b), (c, d) in zip(data[name], data["current"], strict=True))
        print(profile, name, op, *(f"{x:.2f}/{y:.2f}" for x, y in summary), wins)
    assert not list(rows)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) < 2:
        raise SystemExit("use assertions with one or more screen logs")
    for arg in sys.argv[1:]:
        report(Path(arg))
