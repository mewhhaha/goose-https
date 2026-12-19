# B38 public verification in goose-crypto 0.9.7

**Stock wins all four workloads.** Changing only the provider for
public P-256 verification reduced release fresh p50 by 50.6% and 42.2%.
Both fresh medians and p95s improved against current Goose in every
round in both profiles. Fast small reused latency regressed by 9.1% at
p50 and 21.5% at p95, breaching the [5% guard](../../../SPEC.md#b17-runtime-performance-target).
The experiment stopped before confirmation on a second CPU. It remains
a [disposable patch](provider.diff). No provider default changed.

## Matched DD worker results

Measured 2026-12-19, Linux x64, Xeon Platinum 8370C, CPU 2. Latency in
ms is the median of six round p50 / nearest-rank p95 values. Rotate
through all six orders with one warmup, then 24 timed binary POSTs per
arm, round and workload. The raw logs include the first command, worker
CPU time, peak RSS and executable hashes. [CPU counters](scheduling.txt)
show substantial steal time. [Identical-build testing](../b33/README.md)
previously found wide tail variation. The failed guard stands even
though the change in fast reuse latency cannot be attributed reliably.

| [Release](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 49.6690 / 63.8755 | 24.5590 / 31.1225 | 4.5740 / 6.8320 |
| 3 B reused | 0.4445 / 1.9335 | 0.4355 / 1.7060 | 0.1690 / 0.9505 |
| 64 KiB fresh | 60.4240 / 80.7065 | 34.9060 / 43.2340 | 5.2245 / 8.4810 |
| 64 KiB reused | 10.9180 / 16.2795 | 11.1540 / 14.7180 | 0.8255 / 3.1650 |

| [Fast](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 61.3345 / 93.7520 | 29.1840 / 45.2800 | 4.8300 / 9.6490 |
| 3 B reused | 0.4565 / 2.7905 | 0.4980 / 3.3895 | 0.2210 / 1.8645 |
| 64 KiB fresh | 72.2680 / 105.8440 | 40.5415 / 56.2740 | 5.6400 / 9.3015 |
| 64 KiB reused | 13.4180 / 19.5930 | 13.5110 / 19.1785 | 0.9245 / 3.1890 |

The same loopback TLS 1.3 peer required X25519, AES-256-GCM, the same
P-256 chain, HTTP/1.1 and TCP_NODELAY. Clients used Debian 20250419+deb13u1
plus a test CA. Goose checked the entire CA file before each dispatch.
Each arm had 25 handshakes fresh or one with opt-in serial reuse.
Resumption was off. The driver checked connection counts, final URL,
status, headers and body. Timing excludes process creation, DNS, JS
and the application queue.

## Where the remaining time went

Separate [release](release-trace.txt) and [fast](fast-trace.txt)
diagnostics used three rounds of six warm requests. Values in µs are
medians of round medians. Sum the two verification spans and the record
seal and open spans on each request. Subtract that sum from the same
request's elapsed time before taking quantiles. The remainder includes
other crypto, setup, waits, copies, scheduling and instrumentation.
The columns cannot be added to reproduce the untraced results.

| Release trial | Both signatures | Record calls | Combined | Remaining elapsed | Whole stock |
| --- | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 10,242 | 137 | 10,396 | 12,920 | 4,908 |
| 3 B reused | 0 | 29 | 29 | 842 | 279 |
| 64 KiB fresh | 9,969 | 10,088 | 21,011 | 17,801 | 5,127 |
| 64 KiB reused | 0 | 9,516 | 9,516 | 1,204 | 658 |

In all three release rounds combined calls alone exceeded the stock
median except on small reused requests. Remaining elapsed also exceeded
stock on all four. For fresh 3 B, building the ClientHello took 3,818 µs
and shared-secret work 791 µs. For reused 64 KiB, AES counter work
inside record opening took 8,345 µs and framing took 6.6 µs. Small reused
requests spent 148 µs reading and comparing trust material. These
observations identify costs to revisit with a supported provider.
They do not predict the result of removing work or changing a compiler.

## Provider qualification

The trial pins [SorinS/goose-crypto v0.9.7](https://github.com/SorinS/goose-crypto/tree/da55bdacb58c0b0b88a6e7d601e6b7977893e6be).
Only the 13 digest-checked Goose files for public verification enter
staging. A changed source was rejected. Module imports and namespace
are isolated. The three wide arithmetic ABI names map to the standard
Goose builtins as in [B20](../b20/README.md). No CPU feature detection,
barrier, algorithm or table is patched. This older release has a
different compiler contract from [0.9.9](../b36/README.md). The trial
uses its variable-time path **only on public inputs**. DER and key
checks, allowed digests and failure handling are unchanged. Each fresh
handshake verifies the chain signature and CertificateVerify independently.
There is no cache of verification results or retry on failure.

Both direct profiles passed the 580 arithmetic cases, 13 valid and
49 rejected signature inputs with the standalone and DD linkers. The
five worker suites listed below passed in each profile, including
certificate rejection, cancellation and trust rotation. The trial
leaves record protection with the selected provider. Independent
provider, side-channel, toolchain and native-runtime review remain open.

Isolated [release](isolated-release.txt) and [fast](isolated-fast.txt)
runs and their [release](repeat-release.txt) and [fast](repeat-fast.txt)
repeats used the [B24 public vectors](../b24/README.md), including
negative cases, and identical executable hashes within each profile.
The two release medians in µs for one verification were 12,759 and
9,046 in the trial, 32,951 and 22,886 on Goose 0.9.1, and 124 and
112 via the independent Python OpenSSL binding. A 16,385-byte record
open took 3,720 and 3,549 µs on Goose and 3.70 and 3.72 µs via that
binding. The isolated test has separate inputs and scheduling from
DD. Only the full worker comparison scores.

## Reproduce

Use a disposable full checkout at fec96ddbf0625e58fa11984d27f6b4c7eb6e1139
with the [pinned tools and dependencies](../../../README.md#run-the-tests).
Set `evidence` to this directory in a separate checkout and
`GOOSE_CRYPTO_097` to the root of the unmodified upstream revision
above. Export both as absolute paths. The B19 control is byte-identical
to the selected worker. Both Goose arms use goosew v2026.6-5 direct
memory64 and wtime-aot v0.15.0 x64 guard pages. Stock builds DD
ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae with GCC 14.2.0-19,
libcurl 8.14.1 and OpenSSL 3.5.7. The isolated driver requires Debian
python3-cryptography 43.0.0 on OpenSSL 3.5.7.

```sh
patch --batch --forward --fuzz=0 -p1 < "$evidence/provider.diff"
for profile in release fast
do
  taskset -c 2 python3 -B tests/dd/verify_provider.py --profile "$profile"
  taskset -c 2 python3 -B tests/dd/persistent.py --published --compare-p256 --profile "$profile" --costs --count 6 --rounds 3
  taskset -c 2 python3 -B tests/dd/persistent.py --published --compare-p256 --profile "$profile" --count 24 --rounds 6
  for suite in test dd/compare dd/serial dd/managed dd/distro
  do
    python3 -B "tests/$suite.py" --profile "$profile" --public-verify
  done
  taskset -c 2 /usr/bin/python3 -B tests/dd/provider_cost.py --profile "$profile"
  /usr/bin/python3 -B tests/dd/provider_cost.py --report "$evidence/isolated-$profile.txt" "$evidence/repeat-$profile.txt"
  python3 -B tests/dd/hotspots.py "$evidence/$profile-trace.txt"
done
python3 -B tests/dd/b17.py --gate "$evidence"
```

The last command checks the archived logs and returns 1 for the measured miss.
