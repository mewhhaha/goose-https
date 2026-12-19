# B37 dispatch-time trust checks

**Stock wins all four workloads.** The extra x64 host binding cut
the second file check to 0.5 µs. It failed to deliver a consistent
worker gain. Release p95 increased 17.3% on small reused replies and
8.3% on large fresh replies. Fast small reused p50 fell 22.9%, while
large reused p95 increased 8.0%. The trial stopped at the first
[regression gate](../../../SPEC.md#b17-runtime-performance-target).
The selected worker keeps the shared Linux file API.

## What changed

The [disposable patch](file.diff) moved both regular-file checks to
the trusted Linux x64 runner. Each still calls fstat on the open
descriptor. It also tried two fixed 8 KiB work pages initialized
from immutable zeroes. The candidate kept the directory grant, leaf
validation, no-follow and nonblocking open, file type and length
checks, full byte comparison, EOF check, changed-file handling and
descriptor cleanup. A second opener and private stat ABI would add
maintenance and platform review cost.

Separate [release](release-trace.txt) and [fast](fast-trace.txt)
traces used three rounds of six warm requests. For 3 B reuse the
open plus first check took 7.6 / 7.9 µs in release / fast. The second
check took 0.51 / 0.50 µs. The full comparison still took 89.7 / 96.8 µs.
[The earlier profile](../b35/README.md) measured the original calls
under separate runs. Use only the paired untraced results below to
judge whole-request latency.

## Worker latency on 2026-12-19

Milliseconds, median of round p50 / nearest-rank p95. Six rounds
rotate all arm orders. Each includes a separate first command and
24 timed binary POSTs per worker and workload. Logs include hashes,
first commands, CPU and peak RSS. The same loopback HTTP/1.1 fixture
checked responses, headers, final URL and body, with 25 verified
handshakes fresh or one with opt-in serial reuse. All used TLS 1.3,
X25519, AES-256-GCM, a P-256 chain, Debian 20250419+deb13u1 roots
plus the test CA, TCP_NODELAY and no resumption. Process creation,
JS and scheduling through DD's queue are outside this worker test.

| [Release](release-wall.txt) | Selected Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 57.4135 / 80.4080 | 56.3870 / 76.5525 | 5.5480 / 11.1550 |
| 3 B reused | 0.5810 / 1.9430 | 0.6075 / 2.2795 | 0.2235 / 1.3845 |
| 64 KiB fresh | 68.4285 / 87.8310 | 70.2305 / 95.1400 | 5.9470 / 10.4235 |
| 64 KiB reused | 12.4670 / 15.5950 | 12.4945 / 15.9060 | 1.0240 / 2.9375 |

| [Fast](fast-wall.txt) | Selected Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 62.5120 / 72.6690 | 60.1110 / 69.5915 | 4.7975 / 7.0190 |
| 3 B reused | 0.4610 / 2.1985 | 0.3555 / 1.4070 | 0.1925 / 1.0915 |
| 64 KiB fresh | 74.2800 / 96.4805 | 74.5415 / 94.4815 | 5.7595 / 10.7700 |
| 64 KiB reused | 13.1000 / 16.3435 | 13.5220 / 17.6515 | 0.8715 / 3.3050 |

[CPU 2 counters](scheduling.txt) show roughly half the interval as
steal time. [Identical-build variation](../b33/README.md) limits
attribution, particularly in the tail. No second-CPU confirmation.

## Reproduce

Use a disposable full checkout at fec96ddbf0625e58fa11984d27f6b4c7eb6e1139.
Point `evidence` to this directory in a separate checkout. Use the
[pinned direct build](../../../README.md) with goosew v2026.6-5 and
wtime-aot v0.15.0, memory64, x64, guard pages. The B20 control is
byte-identical to B19. Stock builds DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae
with GCC 14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7. All six
conformance commands below passed in each profile, including
rotation, malformed and nonregular inputs, routed I/O and no replay.

```sh
patch --batch --forward --fuzz=0 -p1 < "$evidence/file.diff"
for profile in release fast
do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --compare-b20 --profile "$profile" --costs --driver-costs --count 6 --rounds 3
  taskset -c 2 python3 -B tests/dd/persistent.py --published --compare-b20 --profile "$profile" --count 24 --rounds 6
  for suite in dd/distro dd/compare dd/serial dd/managed dd/routed test
  do
    python3 -B "tests/$suite.py" --profile "$profile"
  done
done
python3 -B tests/dd/b17.py --gate "$evidence"
```

The last command checks the archived logs and exits 1 for the measured miss.
