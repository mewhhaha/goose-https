# B42 checking the entire CA file in aligned groups

**0 of 4 wins.** Comparing eight words at once helped the isolated
file check. It failed the [worker latency guard](../../../SPEC.md#b17-runtime-performance-target).
On 3 B reuse, release median CPU fell from 0.424 to 0.388 ms but
median wall time rose 11.78%. Fast improved on both metrics in that
workload. Fresh p95 rose 20.07% for 3 B in release and 18.39% for
64 KiB in fast. Keep the existing worker. Stock remains fastest.

## Verified DD worker

Each cell gives p50 / nearest-rank p95 in milliseconds, the medians
of six rounds. CPU tables also show median peak worker RSS in KiB.
The logs record the initial command and trust load separately, then
24 timed POSTs per worker and workload with all six arm orders. First
commands exclude process creation. This is the worker boundary. JS,
DNS and queue time are outside it.

| [Release wall](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 52.8930 / 72.9710 | 54.1435 / 87.6190 | 5.1600 / 9.6470 |
| 3 B reused | 0.5435 / 2.0015 | 0.6075 / 1.9880 | 0.2245 / 1.3720 |
| 64 KiB fresh | 63.2340 / 84.4865 | 62.5230 / 76.9155 | 5.9015 / 10.1075 |
| 64 KiB reused | 12.0120 / 14.6730 | 11.6320 / 14.2825 | 0.7510 / 2.8885 |

| [Release CPU](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 50.7144 / 67.2704 · 8058 | 51.8935 / 74.0045 · 8056 | 3.3531 / 6.1671 · 9508 |
| 3 B reused | 0.4239 / 1.6401 · 7836 | 0.3877 / 1.8512 · 7834 | 0.1494 / 1.1827 · 9432 |
| 64 KiB fresh | 60.7446 / 77.5581 · 8172 | 59.9409 / 72.6518 · 8172 | 4.0182 / 7.9002 · 9592 |
| 64 KiB reused | 11.3420 / 14.3544 · 7944 | 11.1802 / 13.9303 · 7944 | 0.4316 / 2.0621 · 9528 |

| [Fast wall](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 65.6005 / 111.3950 | 64.9440 / 111.2140 | 5.5005 / 9.3910 |
| 3 B reused | 0.4815 / 2.4405 | 0.4345 / 1.4405 | 0.2140 / 1.2445 |
| 64 KiB fresh | 73.7540 / 109.4615 | 74.8100 / 129.5895 | 5.8270 / 12.2445 |
| 64 KiB reused | 13.8650 / 19.6165 | 13.8955 / 17.5475 | 0.8920 / 3.4485 |

| [Fast CPU](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 63.8581 / 106.3475 · 5862 | 63.2371 / 106.2802 · 5864 | 4.0455 / 7.7081 · 9508 |
| 3 B reused | 0.3621 / 1.5103 · 5160 | 0.3173 / 1.3460 · 5164 | 0.1356 / 1.0532 · 9432 |
| 64 KiB fresh | 71.7570 / 103.6111 · 5970 | 72.3846 / 105.0939 · 5980 | 4.1918 / 9.2180 · 9592 |
| 64 KiB reused | 13.1668 / 18.5725 · 5262 | 13.2415 / 16.9064 · 5268 | 0.4839 / 1.8395 · 9528 |

Measured on 2026-12-19, Linux x64, Xeon Platinum 8370C.
[CPU 2 counters](scheduling.txt) show 48.3% steal time in
release and 52.2% in fast. [A prior calibration](../b33/README.md#measuring-variation-with-no-change)
showed differences between identical executables on this shared host.
The measurements do not establish the cause of the tail changes.
The regression guard stopped the experiment before confirmation on
another CPU.

All arms used one loopback binary POST workload over HTTP/1.1 and
TLS 1.3, P-256 authentication, AES-256-GCM, X25519, TCP_NODELAY,
and Debian 20250419+deb13u1 plus the fixture CA. The peer verified
25 handshakes fresh or one with opt-in serial reuse. No resumption.
Each final URL, header sequence, status, body and connection count was
checked. The current and trial workers both read the full CA file at
each dispatch. Libcurl retained its ordinary CA cache.

## What changed

The [patch](trust.diff) groups each 4 KiB page into 64 arrays of eight
aligned 64-bit words. Its equality check combines differences with
bitwise OR, so changes in different words cannot cancel out. This is
a comparison of public file bytes. There is no digest, sampling or new
host import. Both work arrays start zeroed. On a partial read at the end,
the remaining positions in both arrays still match from initialization
or the last equal page. The separate EOF check remains mandatory.

The expanded [fixture](../../../tests/dd/roots.goose) tests the selected
worker and this trial on lengths up to 1 MiB. It changes each byte of
the first and last 64-byte spans and changes two matching bit positions
across a word, group or page boundary. It also exercises failed and
closed descriptors, EOF, length mismatch and reparsing.

The first suite wrapper exited 1 despite reporting success for each
test. Its result is inconclusive. The [independent rerun](conformance.txt)
captured a zero exit status from each of the 12 commands listed below,
six per profile. These worker tests do not qualify the full event
loop, live DNS, shared-memory threads or WASI.

## Separate diagnostics

The [isolated check](screen.py) ran the same [direct module](timing.goose)
against the two trusted linkers on the 222,073-byte pinned public Debian
bundle, with a pre-opened file and no TLS. Six rounds alternated order.
For each round take the median of ten batches, each timing 128 full
comparisons. The table gives the median of those six values in µs.
Independent byte mutations and short and long inputs ran outside the
timer. No process startup or certificate parsing is in this measurement.

| Profile | Current | Trial | Trial lower |
| --- | ---: | ---: | ---: |
| [Release](isolated-release.txt) | 358.938 | 245.500 | 6/6 |
| [Fast](isolated-fast.txt) | 171.150 | 113.151 | 5/6 |

Other conformance work ran on different CPUs during some diagnostics,
including the isolated release run. Compare only within a row. The
instrumented DD runs used a separate fixture with a test root, three
rounds of six timed requests and the same two linkers. For 3 B reuse the
full comparison span went from 97.98 to 74.07 µs in [release](release-trace.txt)
and 108.33 to 182.91 µs in [fast](fast-trace.txt). The stage readings
include scheduling. Only the uninstrumented matched worker decides
adoption.

## Reproduce

Use an isolated full checkout of
`0ea45928be23345bb65633f9d8f09ec032c8d128` and set `evidence` to
this directory in a separate checkout. The recorded builds used its
parent 0642e3c with the same two test changes. Use [the direct setup](../../../README.md#run-the-tests)
and pinned Debian packages from [the host inventory](../b33/aa/host.txt).
Both Goose builds use goosew v2026.6-5 direct memory64 and wtime-aot
v0.15.0 x64 with guard pages. Release uses -O2 and fast -O0 with
baseline. DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae builds independently
using GCC 14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7.

```sh
set -eu
for profile in release fast
do
  python3 -B tests/dd/distro.py --profile "$profile"
done
patch --batch --forward --fuzz=0 -p1 < "$evidence/trust.diff"
for profile in release fast
do
  for suite in dd/distro dd/compare dd/serial dd/managed dd/routed test
  do
    python3 -B "tests/$suite.py" --profile "$profile"
  done
  taskset -c 2 python3 -Bu "$evidence/screen.py" --profile "$profile"
  taskset -c 2 python3 -Bu tests/dd/persistent.py --published --profile "$profile" \
    --compare-b20 --costs --driver-costs --count 6 --rounds 3 > "$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "$profile-trace.txt"
  taskset -c 2 python3 -Bu tests/dd/persistent.py --published --profile "$profile" \
    --compare-b20 --count 24 --rounds 6 > "$profile-wall.txt"
  python3 -B tests/dd/b17.py "$profile-wall.txt"
done
python3 -B tests/dd/b17.py --gate .
```

The timing gate returned 1 for the archived comparison. It does not
test production trust, platform durability or provider safety.
