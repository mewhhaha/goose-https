# B43 combined DD transport trial

**Native DD/libcurl won all four workloads on both CPUs.** Against
current Goose the trial cut fresh release p50 by 51–53% for 3 B
and 41–43% for 64 KiB. Both fresh p50 and p95 fell together in
all six release rounds on each CPU. Reused 3 B release p50 fell
20–21%. The large reused response showed no consistent improvement.

Both profiles cleared the regression guard on CPU 2. On [CPU 4](repeat/README.md),
release 64 KiB reuse p95 rose **15.48%**. Fast 3 B reuse p50 and
p95 rose **10.53%** and **16.87%**. The [full gate](../../../SPEC.md#b17-runtime-performance-target)
rejected this candidate. Keep the current worker and treat the
combination as an experiment.

## Matched release traffic

![For a fresh 64 KiB reply the trial reduced median latency to 37.24 and 35.37 ms on CPUs 2 and 4. Stock took 5.79 and 5.10 ms.](64k-fresh.svg)

![For 64 KiB reuse, trial medians were 11.37 and 11.06 ms versus 0.92 and 0.65 ms for stock. Trial p95 rose from 14.91 to 17.22 ms on CPU 4.](64k-reused.svg)

The bars start at zero. Each figure uses its own millisecond scale.
The two CPUs are independent pinned runs on the same shared Linux x64
Xeon Platinum 8370C VM on 2026-12-19. They used identical executable
hashes. [CPU 2](scheduling.txt) and [CPU 4](repeat/scheduling.txt)
reported substantial steal time. [Identical binaries](../b33/README.md#measuring-variation-with-no-change)
also showed tail variation here. Avoid attributing the regressions to
a particular component. Neither run can be discarded.

## CPU 2 measurements

Each cell gives the median of six round p50 / nearest-rank p95
statistics in ms. CPU tables append median peak worker RSS in KiB.
Compared with the current worker, the trial added about 1.2 MiB to
release peak RSS. The raw logs separate each first command and its
trust load from the 24 warm requests per arm per round. Each workload
rotated all six arm orders. Timing excludes process creation, DD
scheduling, JS and DNS.

Each arm sent the same binary POST to a loopback HTTP/1.1 peer over
TLS 1.3, X25519, P-256 authentication, AES-256-GCM and TCP_NODELAY.
All used Debian 20250419+deb13u1 plus the test root. Both Goose arms
compared the entire CA file before each dispatch. Stock retained its
usual CA cache. The peer required 25 fresh handshakes or one with
opt-in serial reuse. No resumption or replay. Every status, header
sequence, final URL, body and connection count was checked.

| [Release wall](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 52.2395 / 64.6525 | 25.5790 / 34.7510 | 4.8535 / 8.3530 |
| 3 B reused | 0.5160 / 2.7075 | 0.4140 / 2.2025 | 0.2160 / 1.1510 |
| 64 KiB fresh | 64.9980 / 93.2655 | 37.2355 / 47.6390 | 5.7920 / 11.7695 |
| 64 KiB reused | 11.4980 / 16.4150 | 11.3650 / 15.0760 | 0.9190 / 2.6785 |

| [Release CPU](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 50.2955 / 62.9218 · 8060 | 23.7845 / 32.0187 · 9300 | 3.0256 / 6.0312 · 9508 |
| 3 B reused | 0.3933 / 2.5031 · 7838 | 0.3080 / 2.0145 · 9080 | 0.1291 / 0.7457 · 9432 |
| 64 KiB fresh | 62.1078 / 88.0053 · 8172 | 34.8132 / 44.2979 · 9414 | 3.8472 / 8.3737 · 9592 |
| 64 KiB reused | 10.7753 / 16.1523 · 7944 | 10.9200 / 13.9089 · 9192 | 0.4557 / 1.7049 · 9528 |

| [Fast wall](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 61.8710 / 84.8410 | 29.4285 / 38.9550 | 5.2650 / 10.7090 |
| 3 B reused | 0.4225 / 1.7530 | 0.3815 / 1.8005 | 0.1795 / 1.0045 |
| 64 KiB fresh | 74.9305 / 108.5910 | 41.3180 / 60.8265 | 5.5990 / 8.7330 |
| 64 KiB reused | 15.2175 / 27.2675 | 13.6580 / 23.7210 | 0.8630 / 3.1905 |

| [Fast CPU](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 59.8593 / 81.0752 · 5860 | 27.0625 / 31.9487 · 6298 | 3.6300 / 7.6261 · 9508 |
| 3 B reused | 0.3105 / 1.3891 · 5162 | 0.2747 / 1.5024 · 5588 | 0.1193 / 0.4204 · 9432 |
| 64 KiB fresh | 72.6171 / 96.8169 · 5972 | 39.1507 / 54.4073 · 6406 | 3.4178 / 6.9208 · 9594 |
| 64 KiB reused | 14.7943 / 22.8526 · 5266 | 13.2549 / 21.3194 · 5706 | 0.4535 / 2.1367 · 9528 |

## Why the remaining gap matters

The separate [release trace](release-trace.txt) uses three rounds of
six warm requests with the same checks. Times in ms are medians of
the round medians. Group the two signature calls and all record calls
on the same request before calculating the combined time. Calculate
the rest from that request's elapsed time before taking medians.
Separate column medians need not sum to elapsed time. The clocks
include scheduling and instrumentation.

| Release workload | Current signatures | Trial signatures | Trial records | Combined trial | Rest of trial | Whole stock |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 38.291 | 10.545 | 0.129 | 10.750 | 17.230 | 4.934 |
| 3 B reused | 0 | 0 | 0.031 | 0.031 | 0.696 | 0.473 |
| 64 KiB fresh | 37.906 | 11.297 | 10.894 | 21.856 | 16.620 | 5.743 |
| 64 KiB reused | 0 | 0 | 10.019 | 10.019 | 1.491 | 1.287 |

In every traced release round the combined time exceeded stock's whole
request median for both fresh cases and 64 KiB reuse. For 64 KiB reuse
the AES counter work inside record opening took 9.093 ms. For 3 B
reuse, receive setup fell from 45.0 to 3.5 µs and the full trust read
from 192.9 to 145.9 µs. The [fast trace](fast-trace.txt) remains
separate. These diagnostics cannot qualify a build for adoption.

[The provider probe](../b36/README.md) shows which native imports
remain unavailable. A compatible, independently reviewed provider
would still need the same vectors, negative cases and matched
workloads. [Other TLS setup](../b39/README.md) and DD integration
also need improvement. No provider acceleration is assumed.

## What ran

This combines the [public verification trial](../b38/README.md),
the [private receive buffer](../b33/README.md) and the [whole CA file
comparison](../b42/README.md). Each targets a different measured cost.
There is no shared scratch space or cached signature result. The public
verifier handles P-256 public inputs only. All secret operations and
AES-256-GCM remain on the selected provider. The experiment leaves
certificate, usage, time, hostname, egress, cancellation and no-replay
checks in place. It does not qualify any new provider for production.

The [local checks](checks.txt) cover 580 arithmetic cases, 13 valid and
49 rejected signature inputs with the standalone and DD linkers in each
profile. The direct worker tests exercised streaming, certificate
rejection, response parity, cancellation, a preselected libcurl fallback,
owner isolation, lease expiry, signed withdrawal and CA rotation.
Full JS scheduling and live DNS are outside this worker experiment.
[Staged JS verification](../b44/README.md) runs separately from these
worker timings.

## Reproduce

Use an isolated full checkout of
`0ea45928be23345bb65633f9d8f09ec032c8d128` on the [pinned host](host.txt).
It includes the earlier public-verifier and receive patches. Set
`evidence` to the absolute path of this directory in a separate
checkout. Export `GOOSE_CRYPTO_097` pointing at an unmodified
[SorinS/goose-crypto v0.9.7](https://github.com/SorinS/goose-crypto/tree/da55bdacb58c0b0b88a6e7d601e6b7977893e6be)
tree. The loader verifies 13 source digests. The [primary tools](../../../README.md#run-the-tests)
are goosew v2026.6-5 direct memory64 and wtime-aot v0.15.0 x64 guard
pages with the trusted DD bindings. Release uses -O2 and fast -O0 with
baseline. DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae builds independently
with GCC 14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7. The B19 control
has the same executable hashes as the selected worker.

```sh
set -eu
patch --batch --forward --no-backup-if-mismatch --fuzz=0 -p1 < docs/benchmarks/b38/provider.diff
patch --batch --forward --no-backup-if-mismatch --fuzz=0 -p1 < docs/benchmarks/b33/receive.diff
patch --batch --forward --no-backup-if-mismatch --fuzz=0 -p1 < "$evidence/../b42/trust.diff"
for profile in release fast
do
  python3 -B tests/dd/verify_provider.py --profile "$profile"
  for suite in test dd/compare dd/serial dd/managed dd/distro
  do
    python3 -B "tests/$suite.py" --public-verify --profile "$profile"
  done
done
for profile in release fast
do
  taskset -c 2 python3 -Bu tests/dd/persistent.py --published --profile "$profile" \
    --compare-p256 --costs --count 6 --rounds 3 > "$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "$profile-trace.txt"
  taskset -c 2 python3 -Bu tests/dd/persistent.py --published --profile "$profile" \
    --compare-p256 --count 24 --rounds 6 > "$profile-wall.txt"
  python3 -B tests/dd/b17.py "$profile-wall.txt"
done
python3 -B tests/dd/b17.py --gate .
```

Repeat the timing commands with CPU 4 and a separate output directory.
Both archived pairs return 1 from the timing gate. An incomplete pair
is an error. Check the archived data with `python3 -B tests/dd/check_b17.py`
from the checkout containing these results.
