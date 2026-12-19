# B40 profile-guided optimization on the full DD transport

**0 of 4 wins.** The actual trusted DD linker accepted both profile
generation and use. Release fresh p50 fell 4.0% at 3 B and 6.5% at
64 KiB, but p95 rose 6.4% and 5.4% respectively. The 3 B reuse median
rose 21.6%. At 64 KiB reuse, 3 of 6 release rounds lowered both latency
statistics against current Goose. In fast, median latency went up in
all four cells by 119% to 374%. The large worker behaves differently
from the [isolated vector test](../b30/README.md). Neither build
passed the [regression gate](../../../SPEC.md#b17-runtime-performance-target).
The selected compiler settings stay unchanged.

## Measurements

Wall and CPU values are medians of six round p50 / nearest-rank p95
values. RSS is the median of the six worker high-water marks. Wall
latency is in ms. Raw logs separate the first command and include the
three executable hashes, request counts and connection counts. The
first command includes the initial CA load and excludes process creation.
The 24 subsequent timed requests per arm and workload rotate through
all six orders. No profiling counters run in the measured binaries.

| [Release](release-wall.txt) | Current Goose | PGO | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 75.3390 / 101.4620 | 72.2965 / 107.9585 | 7.5400 / 12.6955 |
| 3 B reused | 0.7070 / 3.2740 | 0.8595 / 3.0230 | 0.3030 / 2.0280 |
| 64 KiB fresh | 95.4060 / 141.4085 | 89.2520 / 149.0270 | 8.1775 / 17.8360 |
| 64 KiB reused | 14.2645 / 19.1050 | 14.0810 / 18.5505 | 1.2040 / 3.2550 |

| Release CPU p50 / p95 in ms and peak RSS in KiB | Current Goose | PGO | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 72.6338 / 99.6178 · 8060 | 69.4684 / 102.7083 · 7548 | 5.0373 / 7.2605 · 9516 |
| 3 B reused | 0.4560 / 3.1499 · 7840 | 0.5004 / 2.2245 · 7262 | 0.1867 / 1.8847 · 9432 |
| 64 KiB fresh | 90.9654 / 129.0595 · 8168 | 85.9375 / 140.5899 · 7656 | 5.7790 / 14.9315 · 9592 |
| 64 KiB reused | 13.7270 / 18.6433 · 7942 | 13.4482 / 17.8783 · 7364 | 0.5519 / 2.2942 · 9532 |

| [Fast](fast-wall.txt) | Current Goose | PGO | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 81.4685 / 98.9675 | 299.1145 / 341.8430 | 7.1680 / 11.3360 |
| 3 B reused | 0.6345 / 2.2430 | 1.3905 / 4.1275 | 0.2585 / 1.6405 |
| 64 KiB fresh | 98.3035 / 117.2290 | 383.9815 / 519.7835 | 7.5805 / 15.6525 |
| 64 KiB reused | 17.3440 / 25.9240 | 82.2075 / 125.5155 | 1.2720 / 3.8075 |

| Fast CPU p50 / p95 in ms and peak RSS in KiB | Current Goose | PGO | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 78.5010 / 94.9710 · 5860 | 295.8986 / 338.9488 · 5464 | 4.8489 / 7.5774 · 9516 |
| 3 B reused | 0.4650 / 2.1049 · 5160 | 1.1947 / 3.2838 · 4702 | 0.1709 / 1.0917 · 9432 |
| 64 KiB fresh | 95.2415 / 112.7668 · 5972 | 375.4538 / 505.8327 · 5580 | 5.1705 / 9.2539 · 9592 |
| 64 KiB reused | 16.5799 / 24.0988 · 5266 | 80.8466 / 100.1928 · 4808 | 0.5829 / 3.0207 · 9528 |

Measurements on 2026-12-19 used Linux x64, Xeon Platinum 8370C and
[CPU 2](scheduling.txt) on a shared VM. Steal time was substantial.
Treat small or mixed changes as inconclusive. The failed guards
stopped this trial before second-CPU confirmation.

## What was measured

The [screen](screen.py) builds the original worker and reproduces its
SHA-256 using the same Wasm module and trusted linker. It generates
a temporary PGO build from that module. A separate disposable issuer
and eight verified binary replies of 127 to 49,152 bytes exercise
startup, verified TLS 1.3 and serial reuse. The compiler consumes the
resulting profile with `--pgo-use` on the same module. The profile,
local test keys and trained program exist only inside temporary
directories. Do not collect production profiles or publish training
data. Independent review of generated code and timing remains open.

With [release](release-checks.txt), the original and trained files
were both 5,051,036 bytes with different hashes. With [fast](fast-checks.txt),
they were 2,808,908 and 4,760,572 bytes. Both fast commands use
`--baseline`. The PGO option changes the generated executable. The
trial does not attribute its slowdown to a particular compiler pass.
Fresh keys, scheduling and profile counts may change the trained
binary hash on repeat runs. The selected and stock hashes are required.

Before timing, each binary rejected expired, future, corrupted,
wrong-usage, incomplete-chain, wrong-issuer and wrong-name certificates.
OpenSSL separately checked the new issuer and hostname controls.
Both binaries rejected truncated responses and handled cancellation
and deadlines without an extra TCP connection. Eight replies on one
verified lease had exact status, URL, headers and body. These are
worker checks on controlled traffic. The full server and independent
review gates remain separate.

The timed peer used a third independent test issuer and the same
Debian 20250419+deb13u1 bundle plus fixture CA for all three clients.
Each sent the same binary POST with HTTP/1.1 over TLS 1.3, P-256
authentication, X25519, AES-256-GCM and TCP_NODELAY. FD counts and
every complete response were checked. One measured round required
25 fresh handshakes or one with opt-in serial reuse. No resumption,
alternate transport or replay was allowed. JS and the scheduler are
outside these measurements.

## Reproduce

Use a full checkout at 72247d4eeeb6b483be5eb32c17d0a4faa58d3d4f and
point `evidence` at this directory in a separate checkout. The
[direct pins](../../../README.md#run-the-tests) are goosew v2026.6-5
memory64 and wtime-aot v0.15.0 x64 guard pages. The loader uses the
standard trusted DD bindings. Release uses -O2 and fast -O0 with
baseline. DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae builds against
GCC 14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7 for the stock arm.

```sh
for profile in release fast
do
  taskset -c 2 python3 -B "$evidence/screen.py" --profile "$profile" > "$profile-wall.txt"
  python3 -B tests/dd/b17.py "$profile-wall.txt"
done
python3 -B tests/dd/b17.py --gate .
```

Add `--check-only` to skip timing. The gate requires both complete
wall logs. It returned 1 for the archived comparison.
