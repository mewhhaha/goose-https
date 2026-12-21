"""Summarize a routed worker wall log. Timings alone cannot approve a change."""
from itertools import product
from math import isfinite
from pathlib import Path
import re
from statistics import median
import sys

# Immutable direct builds of the last routed HTTP / AAAA / WebCrypto pin.
B17 = "a1437881cddd78d3647509521a8a8b567e591621"
DIGEST = {
    ("fast", False): "7da15494d12665f10af411ef4bb5ab46ed46e9abbb57653d561f4cd7ac875941",
    ("fast", True): "e6b47514a91c5be8f512f6eda6a951e039ac0b77de61e50f41b409c98d286b6e",
    ("release", False): "d5a3e07f9b911b42cf75de3a4722d3c4aba2f0d16da831898ea9afc05edcbee0",
    ("release", True): "5af4fe8d2c32b0206655ef852442faef9632209d6fd024c559fab8025c30a4b5",
}

B18 = "63274a22d6952491281f9822cad662fe4f8d37d6"
LEAN = {
    ("fast", False): "a87d5bb9592d532344a2bc4a6ab96d9be69e00fcc808ba35a4f3f3e27a2be21c",
    ("fast", True): "6ca49384b19c84ac7e00be27ee66462fd14249a60f65ce2540d65f75132d109c",
    ("release", False): "28fc5d7825f1c63f47e6a2ecf789b7e2865dc992621cd75e4ff69611d67969f8",
    ("release", True): "4722833e9058d0f9b1e64df473d560b0b42a986122d4d610b39773759f019d5a",
}

B19 = "be2e630ba02a1b2e87ad060c84818ca4e954e4ff"
SNAPSHOT = {
    ("fast", False): "5cf75e42511e90e046ceea68ec9da2595609fdae35df5794392ff9a2fc75ef4b",
    ("fast", True): "38e893279c332f63fce589407f8a3370c235c6c18995fb4d9e6f039aa5bd37ff",
    ("release", False): "050d31230696cd8c63c73f1d50748fd64e414a6328f1d630afe641e7880362d6",
    ("release", True): "a5a40d18be36b96f027684d96ec634bb2ef668a51e2c8cc9cd01c0e6da545556",
}
# B20 adds a test-only verifier. Its default worker is byte-identical.
B20 = "85f34d2092768967f43257693546664268cb207f"
# B45 re-establishes an immutable control under the current direct toolchain
# (goosew v2026.6-11 / wtime-aot v0.18.4) at the Astra-verified baseline e5e40fe.
B45 = "e5e40fe13d184b8e16cd4feeb0001e05cb55cebd"
V2026_6_11 = {
    ("fast", False): "d92b326eb70630d383f6cc9adf12f1967e95ff328b47ae0ee24f94ff7a87b52d",
    ("fast", True): "a74825d0fccb33c2e8da74b59ef7062fd96b2e7547f77ee37399e84982f67392",
    ("release", False): "6fe6a6991fcf3b37f968b7d3f7c62938d77449b93b336643f4cc3385c25e5d66",
    ("release", True): "ea4a1a7a9ab66cb9f5be2ff55cb048d1e738bbefca7eb323532d05a1eb89a1d5",
}
# B46 establishes an immutable control under goosew v2026.6-13 / wtime-aot v0.18.21
# with synchronized goose-linux f0ad594 and goose-codecs 54c7e45 at 339768f.
B46 = "339768f2c2cc0c6f14c572cc08bfa0b317b25b88"
V2026_6_13 = {
    ("fast", False): "b1ba11620f34f42b71229a81e07c9bed5876110764837f0e4b9296584b52cac8",
    ("fast", True): "bc147ac7927e914630736c77eb8a79ddeb1bd79e27993f52eba83861f4a89979",
    ("release", False): "9228a7febb58543ec16261ace65a4601597b9517e8e41bd15956ac7b794e1190",
    ("release", True): "1d096854cf25e693744e3ed7d3e840ad808e869288bc39f56ff3889f485263d9",
}
# B47 compares the wtime-aot v0.18.25 toolchain upgrade against the immutable
# Astra-verified v0.18.21 B46 shipping worker at 6c5ffab and independent stock.
B47 = "6c5ffab2c55a8df58cc82fdd19afdbf61647f3b6"
V0_18_21_SHIP = {
    ("fast", False): "883fc56a1baf75f169f2ff0bc3308f21631832eb44da64b5c684bd4bf88c5a37",
    ("fast", True): "8989fb3b39f2c07145f8ba193dfea1bd95255f249104d2668e3d961d9a12cfe9",
    ("release", False): "b47227ac562edb7aac986aac239d84f3255ffd9fa997fe156326a1c13e42db1d",
    ("release", True): "6969844c912af18ea135453af307e71b76a06983982ac1db0cbb65f1dcff6afc",
}
BUILDS = {B17: DIGEST, B18: LEAN, B19: SNAPSHOT, B20: SNAPSHOT, B45: V2026_6_11, B46: V2026_6_13, B47: V0_18_21_SHIP}

CELLS = list(product(("3B", "64KiB"), ("fresh", "reused")))
ARMS = ("before", "goose", "curl")
# Stock transport.c and the pinned DD curl.c, built independently with
# Debian GCC 14.2.0-19. Check dynamic libraries separately on the run host.
STOCK = "ddad051df552f67316ff606f1d1a6e9e0c7d54c2e7fb99474df5d41c9112bffb"
FIELDS = ("first_ms", "wall50", "wall95", "cpu50", "cpu95", "peak_KiB")


def read(lines):
    # Ignore compiler diagnostics only before the build identity.
    lines = iter(lines)
    identity = next(line for line in lines if line.startswith("profile "))
    _, profile, ref, commit, digest, arm, candidate, stock, curl = identity.split()
    hashes = BUILDS[commit]
    assert (ref, digest, arm, stock) == ("control", hashes[profile, False], "candidate", "curl")
    assert all(re.fullmatch("[0-9a-f]{64}", value) for value in (candidate, curl))
    rows = {(cell, arm): [] for cell in CELLS for arm in ARMS}
    for index in range(1, 7):
        assert next(lines) == f"round={index} published=True instrumented=False borrow=False"
        for size, policy in CELLS:
            for name in ("goose", "curl", "before"):
                key = f"{name} {policy} {size}"
                first = re.fullmatch(rf"first {key} ms=([0-9.]+) cpu_ms=[0-9.]+ peak_kib=(\d+)", next(lines))
                connections = 25 if policy == "fresh" else 1
                records = 1 if size == "3B" else 5
                row = re.fullmatch(
                    rf"{key} n=24 handshakes_including_warmup={connections} median=([0-9.]+)ms p95=([0-9.]+)ms "
                    rf"records={records} cpu_ms=([0-9.]+) cpu_p95_ms=([0-9.]+) fds=\d+\.\.\d+ "
                    r"peak_kib_warmup_to_last=(\d+)\.\.(\d+)", next(lines))
                assert first and row and first[2] == row[5]
                values = tuple(map(float, (first[1], *row.groups()[:4], row[6])))
                assert all(isfinite(x) and x > 0 for x in values)
                assert values[1] <= values[2] and values[3] <= values[4]
                rows[(size, policy), name].append(values)
            for metric in ("wall", "cpu"):
                assert re.fullmatch(rf"{metric} before-minus-goose median_ms=-?[0-9.]+ positive=\d+/24", next(lines))
    assert not list(lines)
    return profile, rows


def compare(samples, reference):
    # Require both latency measures to improve in the same round.
    lower = sum(x[1] < y[1] and x[2] < y[2] for x, y in zip(samples, reference, strict=True))
    ratios = tuple(median(row[i] for row in samples) / median(row[i] for row in reference)
                   for i in (1, 2))
    return lower, ratios


def beats_stock(paired, stock_ratios, previous_ratios):
    # Passing the 5% adoption guard permits small regressions. The all-cell
    # performance target is stricter and permits none.
    return paired >= 5 and max(stock_ratios) <= 0.95 and max(previous_ratios) <= 1


def report(path):
    profile, rows = read(path.read_text().splitlines())
    print(path, profile, *FIELDS)
    guard = True
    passed = 0
    for cell in CELLS:
        control, candidate, stock = (rows[cell, arm] for arm in ARMS)
        for name in ARMS:
            print(*cell, name, *(f"{median(col):.4f}" for col in zip(*rows[cell, name], strict=True)))
        wins, delta = compare(candidate, control)
        faster, ratio = compare(candidate, stock)
        guard &= max(delta) < 1.05
        passed += int(beats_stock(faster, ratio, delta))
        print("candidate vs control", *(f"{(r-1)*100:+.2f}%" for r in delta),
              f"both lower vs control {wins}/6 vs stock {faster}/6")
    print("5% regression guard", "clear" if guard else "reject",
          profile, f"cells meeting latency thresholds {passed}/{len(CELLS)}")


def score(directory):
    """Check a paired trial. No timing log can prove provenance or conformance."""
    control = None
    profiles = {}
    candidates = set()
    for profile in ("release", "fast"):
        lines = (directory/f"{profile}-wall.txt").read_text().splitlines()
        actual, rows = read(lines)
        assert actual == profile
        _, _, _, revision, digest, _, candidate, _, stock = next(
            line for line in lines if line.startswith("profile ")).split()
        assert revision in (B19, B20, B45, B46, B47) and stock == STOCK
        assert candidate not in (digest, stock) and candidate not in candidates
        candidates.add(candidate)
        if control is None:
            control = revision
        assert revision == control
        profiles[profile] = rows
    results = {}
    for cell in CELLS:
        before, candidate, stock = (profiles["release"][cell, arm] for arm in ARMS)
        _, delta = compare(candidate, before)
        pairs, ratios = compare(candidate, stock)
        _, fast = compare(profiles["fast"][cell, "goose"], profiles["fast"][cell, "before"])
        results[cell] = (beats_stock(pairs, ratios, delta), max(fast) < 1.05, pairs, ratios, delta, fast)
    return results


def gate(directory):
    results = score(directory)
    wins = 0
    for cell, (release, fast, pairs, ratios, delta, check) in results.items():
        wins += int(release and fast)
        print(*cell, "paired", f"{pairs}/6", "release / stock", *(f"{v:.3f}" for v in ratios),
              "release / control", *(f"{v:.3f}" for v in delta),
              "fast / control", *(f"{v:.3f}" for v in check),
              "pass" if release and fast else "miss")
    print(f"{wins}/{len(CELLS)} workloads passed both timing gates. Conformance checked separately.")
    return wins == len(CELLS)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) < 2:
        raise SystemExit("python3 -B tests/dd/b17.py WALL_LOG ... or --gate DIRECTORY (assertions required)")
    if sys.argv[1] == "--gate":
        if len(sys.argv) != 3:
            raise SystemExit("give one directory with fast-wall.txt and release-wall.txt")
        try:
            ok = gate(Path(sys.argv[2]))
        except (OSError, KeyError, ValueError, AssertionError, StopIteration) as error:
            print("Incomplete, invalid or unpinned B17 timing pair", type(error).__name__, file=sys.stderr)
            raise SystemExit(2)
        raise SystemExit(0 if ok else 1)
    for file in sys.argv[1:]:
        report(Path(file))
