# B21 socket and CA setup trial

**Rejected.** Both measurements improved the median on short reused
connections. Other cells exceeded the [regression limit](../../../SPEC.md#b17-runtime-performance-target).
Stock remained faster at p50 on every workload. Keep the B19 execution
path, which is also the default at B20.

The [trial patch](setup.diff) initializes a fresh 18,437-byte receive
buffer from a fixed zero image. Each request still gets a private copy.
It also runs the second regular-file and size check in the trusted
comparison call on a candidate CA snapshot hit. This avoids marshaling
an extra Linux stat structure. Both versions use the same granted
directory, no-follow open, file descriptor, whole-file byte comparison,
EOF, time checks and reparse on change. Neither variant changes crypto.

## Paired results

2026-12-19, Linux x64, shared Xeon Platinum 8370C. The two rounds of
experiments used identical worker and stock binary hashes. All three
clients, the driver and the peer ran on the same logical CPU in each
experiment. Each row gives the candidate's percentage change relative
to the selected Goose worker. Values are p50 / p95, in that order.
Negative means faster. A 5% increase in either statistic rejects the trial.

| CPU | Profile | Fresh 3 B | Reused 3 B | Fresh 64 KiB | Reused 64 KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| 2 | Release | +2.80 / −4.77 | −26.86 / −15.16 | −0.39 / +3.04 | −1.52 / −16.18 |
| 2 | Fast | −3.85 / +0.11 | −23.47 / −7.18 | −3.25 / **+17.01** | +3.16 / +0.10 |
| 4 | Release | −0.27 / −4.86 | −22.07 / **+8.39** | +3.08 / −15.39 | **+5.38 / +5.55** |
| 4 | Fast | −3.39 / **+25.81** | −10.88 / −15.81 | −1.76 / −10.36 | −3.46 / −1.14 |

On CPU 2 the 3 B reused release p50 moved from 0.6535 to 0.4780 ms.
Stock took 0.2615 ms. On CPU 4 the same comparison was 0.5845 to
0.4555 ms against 0.2305 ms. Separate stage clocks show release socket
setup dropping from 44.3 to 2.8 µs on CPU 2 and from 44.1 to 2.8 µs
on CPU 4. The reduction in setup time does not establish a safe
whole-worker improvement.

| CPU | Uninstrumented wall, first request, worker CPU and RSS | Separate stage traces |
| --- | --- | --- |
| 2 | [Release](cpu2/release-wall.txt) · [Fast](cpu2/fast-wall.txt) | [Release](cpu2/release-trace.txt) · [Fast](cpu2/fast-trace.txt) |
| 4 | [Release](cpu4/release-wall.txt) · [Fast](cpu4/fast-wall.txt) | [Release](cpu4/release-trace.txt) · [Fast](cpu4/fast-trace.txt) |

The [scheduling snapshots](scheduling.txt) are Linux `/proc/stat` ticks.
During a 15-second sample of the fast timing on CPU 2 the steal fraction
was 51.4%. This sample covers only part of that run. The repeat on CPU 4
includes before and after snapshots for each whole command, including
compilation. The release wall command reported 51.2% steal and fast
reported 47.4%. Calculate this as the steal delta divided by the summed
deltas from user through steal, excluding guest fields. Both runs had
substantial scheduling interference. Neither proves why the tails moved.
No transfer, outlier or failed guard was discarded.

## Reproduce

Use the full checkout containing this result, in a disposable directory.
Follow [B19 dependency setup](../b19/README.md#reproduction). The
`--compare-b20` comparison verifies the binary SHA-256 for the
default worker at `85f34d2092768967f43257693546664268cb207f`. This is
the 0.9.1 verifier on both sides. Retain the same [B17 contract](../../../SPEC.md#b17-runtime-performance-target),
including 24 requests per arm per round after a separate first request,
all six orders, six rounds, TLS 1.3, P-256 authentication, X25519,
AES-256-GCM, identical installed roots and no resumption. Serial
connection reuse remains opt-in.

```sh
set -eu
patch -p1 --batch --forward --fuzz=0 <docs/benchmarks/b21/setup.diff
mkdir -p build
for profile in release fast; do
  for gate in distro serial compare; do
    python3 -B "tests/dd/$gate.py" --profile "$profile"
  done
  for cpu in 2 4; do
    prefix="build/cpu$cpu-$profile"
    grep "^cpu$cpu " /proc/stat >"$prefix-schedule.txt"
    taskset -c "$cpu" python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-b20 --count 6 --rounds 3 --costs >"$prefix-trace.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/hotspots.py "$prefix-trace.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    taskset -c "$cpu" python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-b20 --count 24 --rounds 6 >"$prefix-wall.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/b17.py "$prefix-wall.txt"
  done
done
```

For offline verification, run `python3 -B tests/dd/check_b17.py` with
the archived logs in place. Stage clocks are never used to score latency.

The archived patch applied to a disposable B20 checkout reproduced
the tested source files. The distro, serial and DD comparison suites
passed locally in both direct profiles, including directory and invalid
descriptor rejection, size and EOF, one MiB, mutations, CA rotation,
hostname, expiry, usage, signature, cancellation, fallback and no replay.
These checks do not approve a change to the trusted runner.
