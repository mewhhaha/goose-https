# B41 direct guest compiler settings

**0 of 4 wins.** Removing `--wasm-outline` lowered the release 3 B
reuse median by 36.85% but raised p95 by 0.30%. Both statistics
improved together in only two of six rounds against current Goose.
Fresh 3 B p95 rose 13.07% and fresh 64 KiB p50 rose 6.09%.
Fast cleared the regression guard and still lost every workload.
Keep outlining enabled. The [B17 target](../../../SPEC.md#b17-runtime-performance-target)
requires a win on each workload and a second CPU confirmation.
The failed guard ended this trial on CPU 2.

## Measurements

Wall latency in milliseconds is the median of six round p50 / nearest-rank
p95 values. Each arm ran 24 requests after one separately measured
command with a cold trust load, excluding process creation. All six
arm orders ran once. The logs include first-command latency, CPU, peak
RSS, connection counts and worker hashes. [CPU accounting](scheduling.txt)
shows substantial steal time on this shared Linux x64 Xeon Platinum
8370C VM on 2026-12-19. Small or inconsistent changes are inconclusive.

| [Release](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 57.7360 / 94.3020 | 58.3515 / 106.6230 | 5.4715 / 11.5290 |
| 3 B reused | 0.8970 / 2.7040 | 0.5665 / 2.7120 | 0.2465 / 2.4230 |
| 64 KiB fresh | 68.6305 / 125.0475 | 72.8120 / 108.5345 | 6.6075 / 14.1740 |
| 64 KiB reused | 12.3545 / 20.1395 | 12.7565 / 18.1630 | 1.0535 / 3.3915 |

| [Fast](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 64.7060 / 95.3270 | 65.6370 / 87.0985 | 5.2985 / 10.4195 |
| 3 B reused | 0.4815 / 2.0165 | 0.5025 / 1.8745 | 0.2150 / 1.2200 |
| 64 KiB fresh | 76.3025 / 92.0515 | 76.2980 / 92.5305 | 5.6820 / 9.9995 |
| 64 KiB reused | 13.6710 / 18.4090 | 13.3475 / 16.8900 | 0.8030 / 2.4165 |

All three clients sent the same binary POST to a loopback HTTP/1.1
peer with TLS 1.3, P-256 authentication, X25519, AES-256-GCM and
TCP_NODELAY. They used the same Debian 20250419+deb13u1 bundle
plus a test root and verified every response. Each round required
25 fresh handshakes or one with opt-in serial reuse. No resumption
or replay was allowed. The worker measurement excludes JS and the
DD scheduler.

## Compiler and correctness checks

The [checks](checks.txt) cover two independent switches. `selected`
uses outlining. `inline` omits it without forcing any inlining.
`bundled` and `both` add `--wasm-bundled-host` to those two builds
respectively. The latter switch left both the direct Wasm and native
worker byte-identical in each pair, so only the two distinct builds
were timed. Without outlining the release executable grew from
5,051,036 to 5,747,356 bytes. Fast grew from 2,808,908 to 3,206,220.

All four builds passed the [independent vectors](../b24/README.md)
including bad signatures and tags and failed-record erasure. Each
distinct worker rejected seven invalid TLS cases and truncated
responses, and handled timeout and cancellation without extra
connections. Eight replies on one lease matched the expected status,
URL, headers and body. Timing repeated these checks on the actual
binaries before using a new test hierarchy. These results cover the
worker and leave independent provider and native runtime review open.

## Reproduce

Use a full checkout at 72247d4eeeb6b483be5eb32c17d0a4faa58d3d4f.
Set `evidence` to this directory in a separate checkout with the
[sibling fixture](../b40/screen.py). Use the [pinned tools](../../../README.md#run-the-tests)
goosew v2026.6-5 direct memory64 and wtime-aot v0.15.0 x64 guard
pages with the standard DD bindings. Release uses -O2 and fast -O0
with baseline. The stock DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae
arm uses GCC 14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7. The vector
oracle uses Debian Python cryptography 43.0.0 with OpenSSL 3.5.7.

```sh
set -eu
for profile in release fast
do
  taskset -c 2 /usr/bin/python3 -B "$evidence/flags.py" --profile "$profile" --vectors
  taskset -c 2 python3 -B "$evidence/flags.py" --profile "$profile" --workers
  taskset -c 2 python3 -Bu "$evidence/flags.py" --profile "$profile" --measure inline > "$profile.log"
  sed -n '/^profile /,$p' "$profile.log" > "$profile-wall.txt"
  python3 -B tests/dd/b17.py "$profile-wall.txt"
done
python3 -B tests/dd/b17.py --gate .
```

The last command returned 1 for the archived comparison.
