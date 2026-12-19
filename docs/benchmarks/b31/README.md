# B31 portable public verifier

**0 of 4 wins.** Fresh release p50 fell 27.0% at 3 B and 28.4% at
64 KiB against the selected Goose worker. Stock still won every cell.
Fast reuse regressed by 14.35% at 3 B p50 and 18.92% at 64 KiB p95.
The trial fails the [guard](../../../SPEC.md#b17-runtime-performance-target).
There is no change to default verification or TLS.

## What was measured

[bigmongoose 0.9.4](https://github.com/SorinS/bigmongoose/tree/e465003236912ef0557600e4b2a98ada74f70985)
provides the public joint P-256 verification API without the arithmetic
ABI mapping or native CPU helpers of the following release. Its AES and
GCM source files match 0.9.1 byte for byte. It offers no record speedup.
The [disposable adapter](portable.diff) checks the source closure and
separates the module names. It keeps the original strict DER parser
and routes only P-256 verification with 32, 48 or 64 byte digests to
the new implementation. An invalid verdict ends verification. The
upstream algorithm has variable timing on public inputs. Independent
review of input classification, side channels, provider and code
generation is required. No signing, key exchange or WebCrypto call
uses the trial path.

All times are ms, p50 / nearest-rank p95, median of six round results.
One worker per arm and cell per round handled 24 timed binary POSTs
after one separate first command. Orders rotate over all six permutations.
Each fresh set made 25 handshakes. Each opt-in serial reuse set made one.
Both arms and stock used TLS 1.3, X25519, AES-256-GCM, HTTP/1.1, the
same P-256 chain, full Debian 20250419+deb13u1 bundle with the fixture
CA, TCP_NODELAY and no resumption. All final responses and connection
counts were checked. Each wall log includes first-command latency,
worker CPU and peak RSS. These times exclude process launch, DNS, JS
and queues.

| [Release](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 60.2830 / 95.3385 | 44.0130 / 66.3715 | 6.1050 / 14.2430 |
| 3 B reused | 0.7200 / 2.4660 | 0.6460 / 2.5535 | 0.2920 / 1.3045 |
| 64 KiB fresh | 75.2765 / 115.1975 | 53.8840 / 78.9245 | 6.4955 / 12.9120 |
| 64 KiB reused | 13.3545 / 19.1395 | 12.9615 / 19.4965 | 1.0495 / 3.2575 |

| [Fast](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 72.1235 / 100.9845 | 49.3765 / 70.0665 | 6.4025 / 14.0465 |
| 3 B reused | 0.5435 / 2.8795 | 0.6215 / 2.3690 | 0.2270 / 1.7315 |
| 64 KiB fresh | 86.6160 / 123.3030 | 63.4930 / 93.1350 | 6.4570 / 11.3520 |
| 64 KiB reused | 15.3415 / 21.1570 | 15.3160 / 25.1595 | 0.9385 / 3.4635 |

Separate [release](release-trace.txt) and [fast](fast-trace.txt) traces
account for one issuer signature and one CertificateVerify on fresh
connections. Neither runs during warm reuse. Do not attribute reuse
variation to the verifier. On this shared Xeon Platinum 8370C, CPU 2
reported 55% and 54% [steal time](scheduling.txt) over the respective
wall runs. Tail latency is particularly uncertain. No slower result
was discarded.

## Repeat the trial

On 2026-12-19 the base was `53dc732ebf93a279bf78ea69c640fad188685af6`.
Use the [primary setup](../../../README.md#run-the-tests) in a disposable
full checkout. Keep goosew v2026.6-5 direct memory64 and wtime-aot
v0.15.0 x64 guard pages. The [B19](../b19/README.md) control is built
from be2e630. The independent stock transport is DD
`ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae`, GCC 14.2.0-19,
libcurl 8.14.1 and OpenSSL 3.5.7. The common loopback peer ran Python
3.12.14 with OpenSSL 3.5.8. The vector oracle used Debian
`/usr/bin/python3`, cryptography 43.0.0 and OpenSSL 3.5.7.

```sh
set -eu
d=docs/benchmarks/b31
patch --batch --forward --fuzz=0 -p1 < "$d/portable.diff"
for p in release fast; do
  /usr/bin/python3 -B tests/dd/verify_provider.py --profile "$p"
  for check in test dd/compare dd/serial dd/distro dd/managed; do
    python3 -B "tests/$check.py" --public-verify --profile "$p"
  done
done
mkdir measurements
for p in release fast; do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$p" --compare-p256 --rounds 3 --count 6 --costs >"measurements/$p-trace.txt"
  python3 -B tests/dd/hotspots.py "measurements/$p-trace.txt"
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$p" --compare-p256 --rounds 6 --count 24 >"measurements/$p-wall.txt"
  python3 -B tests/dd/b17.py "measurements/$p-wall.txt"
done
python3 -B tests/dd/b17.py --gate measurements
```

[Vector and conformance results](controls.txt) include all 13 valid and
49 rejected cases in standalone and DD builds for both profiles. The
0.9.5 wide arithmetic tests remain in the regular [B20 gate](../b20/README.md).
They do not apply to the 0.9.4 adapter. Keep independent review,
trusted deployment inputs and the [production gates](../../../VERIFICATION.md)
separate from these tests.

## Check the archived score without rebuilding

```sh
python3 -B tests/dd/b17.py --gate docs/benchmarks/b31
```

This pair returns 1 for a measured miss. It checks the paired B19 or
B20 control, independent stock executable hash, six complete rounds,
sample counts, handshakes and separate build profiles. Ratios display
p50 then p95. Values below 1 favor the candidate. A matching executable
hash does not check dynamic libraries or establish common source
provenance. Confirm the pins, inputs and conformance separately.
