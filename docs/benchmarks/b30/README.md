# B30 supported direct optimizer settings

**Keep the selected compiler settings.** Profile-guided optimization
(PGO) improved both p50 and p95 in at most two of six paired rounds
per operation. Size optimization did so in zero rounds. Neither setting
justifies a worker change. The two switches both generated different
binaries. No change was made to the providers or the runtime.

## Isolated public operations

Each row gives p50 / nearest-rank p95 in µs, the medians of six round
statistics. Compare within a row only. The last column counts rounds
where both trial statistics were lower than current Goose. The OpenSSL
column includes Python binding overhead and uses the same public inputs.
These measurements exclude transport, CA and queue work. The
[B17 transport comparison](../../../SPEC.md#b17-runtime-performance-target)
is the only performance score.

| [Release PGO](release.txt) | Current | Profiled | OpenSSL | Both lower |
| --- | ---: | ---: | ---: | ---: |
| 16,385 B AES-256-GCM open | 3,075 / 5,511 | 3,184 / 4,583 | 3.80 / 8.48 | 0/6 |
| P-256 0.9.1 | 23,901 / 34,485 | 33,888 / 68,694 | 110.63 / 491.58 | 0/6 |
| P-256 0.9.5 public trial | 8,735 / 12,296 | 8,308 / 12,497 | 109.88 / 519.72 | 2/6 |

| [Fast PGO](fast.txt) | Current | Profiled | OpenSSL | Both lower |
| --- | ---: | ---: | ---: | ---: |
| 16,385 B AES-256-GCM open | 2,683 / 4,453 | 2,653 / 4,329 | 4.75 / 9.97 | 2/6 |
| P-256 0.9.1 | 25,778 / 38,674 | 25,438 / 43,701 | 117.89 / 951.80 | 1/6 |
| P-256 0.9.5 public trial | 9,094 / 11,696 | 9,150 / 12,952 | 116.27 / 1,259.13 | 2/6 |

Size optimization reduced the isolated release binary from 1,435,704
to 1,015,832 bytes and fast from 1,010,328 to 660,400 bytes.
[Release](size-release.txt) and [fast](size-fast.txt) both show higher
median latency on all three operations. Host scheduling varied widely,
including between the control runs. Use the paired observations.

## Reproduce

Run from the root with the [B24 dependencies](../b24/README.md).
The [screen](screen.py) rebuilds the exact B24 control hash for each
profile, then uses the same Wasm module and guard pages for all arms.
On 2026-12-19 this used Linux x64, Xeon Platinum 8370C, CPU 2,
goosew v2026.6-5 direct memory64, wtime-aot v0.15.0,
Debian cryptography 43.0.0 and OpenSSL 3.5.7. Fast retains -O0 and
baseline. Release retains -O2.

For each operation PGO trains on that public input alone with
`--pgo-gen`, then compiles with `--pgo-use` and discards the profile
after the run. This gives PGO a favorable, specialized input. No
operational traffic or private keys enter the profile. The separate
size run uses `--opt-size` with no training. Each round tests all
three arms in one of six orders, records the first operation separately
and checks 24 further results. The [vector program](../../../tests/dd/provider_cost.goose)
checks public P-256 verdicts, the entire plaintext, bad data and tag
rejection and erasure. See the [provider boundary](../b27/README.md)
for the remaining accelerated import requirements.

```sh
set -eu
d=docs/benchmarks/b30
for profile in release fast; do
  taskset -c 2 /usr/bin/python3 -B "$d/screen.py" --profile "$profile" >"pgo-$profile.log"
  taskset -c 2 /usr/bin/python3 -B "$d/screen.py" --profile "$profile" --size >"size-$profile.log"
done
python3 -B "$d/report.py" pgo-release.log pgo-fast.log size-release.log size-fast.log
python3 -B "$d/report.py" "$d"/*.txt
```

The [report](report.py) prints current, candidate and stock p50/p95
followed by paired improvement count. Modes 0, 1 and 2 select record
open, current verification and the public-only 0.9.5 verifier.
