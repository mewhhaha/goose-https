# B33 receive setup and identical-build calibration

**0 of 4 wins.** Initializing a private receive buffer from an immutable
zero image cut 3 B reuse p50 by 24.6% against Goose in release. Stock
still returned the median response 2.18 times as fast. No round beat
stock in both median and p95 in any cell. At 64 KiB the trial missed
the [guard](../../../SPEC.md#b17-runtime-performance-target) on release
p95 by increasing latency 17.2% fresh and 9.8% reused. Fast reused p95
rose 5.4%. The trial stopped before second-CPU confirmation. The
[selected worker](../b19/README.md) is unchanged.

## Measurements

Times in ms, median of six round p50 / nearest-rank p95 values.
Each worker handled a separate first command and 24 further binary POSTs
in each round. Arm order rotated through all six permutations. Every
response, final URL, header and body was checked. The loopback HTTP/1.1
peer counted 25 handshakes fresh and one with serial reuse, which is opt-in.
All arms used TLS 1.3, X25519, AES-256-GCM, the same P-256 chain, Debian
20250419+deb13u1 bundle with fixture CA, TCP_NODELAY and no resumption.
Goose still compared the full CA file at each dispatch. Logs include the
first command, worker CPU and peak RSS. The worker measurement excludes
process creation, JS, DNS and queueing.

| [Release](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 60.1465 / 112.0540 | 59.5860 / 103.1005 | 5.5645 / 11.0870 |
| 3 B reused | 0.6520 / 2.6630 | 0.4915 / 1.4005 | 0.2255 / 1.5030 |
| 64 KiB fresh | 67.8950 / 98.9295 | 70.7150 / 115.9700 | 6.5800 / 12.8445 |
| 64 KiB reused | 12.8820 / 17.6855 | 12.5470 / 19.4135 | 0.9460 / 3.2765 |

| [Fast](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 62.3430 / 97.5775 | 62.2670 / 96.9750 | 5.1245 / 8.9515 |
| 3 B reused | 0.4705 / 2.1585 | 0.4530 / 1.9265 | 0.2240 / 1.6985 |
| 64 KiB fresh | 76.1145 / 111.9545 | 74.8940 / 107.6145 | 5.6440 / 8.6640 |
| 64 KiB reused | 14.2835 / 22.5295 | 13.7595 / 23.7375 | 0.8935 / 3.0625 |

Separate three-round traces of six timed requests per arm measured
the 3 B reuse socket setup span falling from 45.1 to 2.8 µs in
[release](release-trace.txt) and 18.0 to 2.2 µs in [fast](fast-trace.txt).
The span includes buffer initialization. A timed span cannot by itself
explain the change in end-to-end wall time.

## Measuring variation with no change

A second run compared the exact same executable bytes in the two Goose
arms. Both executable digests match the pinned B20 control within each
profile. The third arm remained independent native DD/libcurl. Same
CPU, tools, request sequence and accounting. Entries show percentage
change between the two identical builds, p50 / p95.

| Control against itself | [Release](aa/release-wall.txt) | [Fast](aa/fast-wall.txt) |
| --- | ---: | ---: |
| 3 B fresh | +1.61 / +10.73 | +0.29 / +3.01 |
| 3 B reused | −1.27 / −19.92 | −15.14 / +13.65 |
| 64 KiB fresh | −0.71 / −12.80 | +0.28 / −1.24 |
| 64 KiB reused | +2.50 / +5.08 | −0.56 / +4.18 |

[CPU 2 counters](scheduling.txt) bracket each command. Linux reported
roughly half of the CPU interval as steal time on this shared host.
Even identical binaries crossed the regression threshold. This single
calibration is no estimate of a confidence interval. It cautions against
attributing all deltas to code. It gives no reason to relax acceptance
criteria. Use repeat runs on a quiet dedicated host for release decisions.

## Reproduction

Use an isolated full checkout at 526cc91fea1f2d88b603d37f5e625028709a03c6
with [direct tools and dependencies](../../../README.md). Apply the
[only change](receive.diff) in that checkout. For calibration use an
unmodified 80437c2d1a21c3bbb3e0bccc5fbae7e16afa2929 checkout and run
the wall command only. The commits differ only in B32 evidence. B20
is the control in both. The [environment](aa/host.txt) records GCC,
libcurl, OpenSSL and library hashes at calibration. Stock builds DD
ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae with GCC 14.2.0-19,
libcurl 8.14.1 and OpenSSL 3.5.7. Use goosew v2026.6-5 direct memory64
and wtime-aot v0.15.0 x64 guard pages in both profiles.

```sh
patch --batch --forward --fuzz=0 -p1 < "$evidence/receive.diff"
for profile in release fast
do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b20 --costs --count 6 --rounds 3
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b20 --count 24 --rounds 6
done
```

From the current checkout check the [archived trial](../../../tests/dd/b17.py)
with `python3 -B tests/dd/b17.py --gate docs/benchmarks/b33`. Exit 1
signals the measured miss. Supplying the `aa` subdirectory returns 2,
as identical binaries cannot establish a performance improvement.

The trial passed these ten standalone and staged DD checks on the same
host. Keep the [separate release gates](../../../VERIFICATION.md) open.

```sh
set -e
for profile in release fast
do
  for test in test dd/compare dd/serial dd/routed dd/managed
  do
    taskset -c 0,1 python3 -B "tests/$test.py" --profile "$profile"
  done
done
```
