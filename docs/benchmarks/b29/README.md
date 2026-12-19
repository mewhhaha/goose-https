# B29 request cost and trust reads

**Stock wins every workload.** The trial cut the release median of
reused 3 B responses by 22.12% against Goose. Fresh 3 B p95 rose by
24.24% in release and 8.15% in fast. Both exceed the
[B17 guard](../../../SPEC.md#b17-runtime-performance-target).
Reject the change and retain the selected worker.

## Same-request costs

Across every instrumented round, both profiles and both Goose builds,
the median time spent verifying signatures and protecting records
exceeded the entire stock median on fresh 3 B, fresh 64 KiB and reused
64 KiB. Only reused 3 B had more room outside the provider. This
observation includes scheduling and instrumentation effects. It
does not establish a lower bound or measure the effect of replacing
a provider.

[Release diagnostics](release-trace.txt), trial worker, in ms.
Each column is a median of three round medians, six warm requests
per round. [Fast diagnostics](fast-trace.txt) use the same commands.
`combined` and `rest` are calculated on the same request before taking
quantiles. Separate medians need not sum.

| Response | Two verifications | Seal and open | Combined | Rest | Trial total | Stock total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 41.653 | 0.131 | 44.576 | 18.694 | 65.018 | 5.679 |
| 3 B reused | 0.000 | 0.032 | 0.032 | 0.494 | 0.533 | 0.243 |
| 64 KiB fresh | 44.351 | 10.518 | 53.406 | 21.570 | 74.054 | 7.731 |
| 64 KiB reused | 0.000 | 10.134 | 10.134 | 1.189 | 11.777 | 1.616 |

The two P-256 spans verify the chain signature and CertificateVerify.
Both run on every fresh handshake. Reuse makes no new handshake.
Seal and open cover the record AEAD calls in both directions. The
remaining time includes other cryptography, trust I/O, protocol work,
the loopback server and scheduling. On reused 64 KiB, AES counter
processing alone took 8.782 ms, tag processing 1.025 ms and HTTP
framing 0.007 ms. The two nested AES spans are already part of open.
See [isolated provider costs](../b24/README.md) and the
[direct import constraint](../b27/README.md).

The [disposable change](trial.diff) doubles the trusted host comparison
pages to 8 KiB, copies immutable zero initializers into private buffers
and checks the second fstat inside the same host call. The regular-file
checks, every byte, EOF, 1 MiB maximum, original directory grant and
same-descriptor mismatch handling remain mandatory. Socket storage
also receives a private copy. In the 3 B reuse trace, full trust reads
fell from 242 to 172 µs and socket setup fell from 44.5 to 3.1 µs.
Benefits did not extend consistently to fresh requests.

## Matched wall results

Median of six round p50 / nearest-rank p95 values, ms. For each
workload each arm gets one first command and 24 further binary POSTs
in the same worker per round. Rotate all six arm orders. Check every
response, including final headers, body, original URL and connection
count. Fresh makes 25 handshakes, opt-in serial reuse makes one.
The first command includes initial trust load. See the logs for that
time, CPU, peak RSS and binary identities. The warm comparison excludes
process creation, DNS, queues and JS.

| [Release](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 57.8660 / 97.8910 | 60.3025 / 121.6200 | 5.8195 / 9.6685 |
| 3 B reused | 0.5560 / 3.0410 | 0.4330 / 1.7760 | 0.2380 / 1.3835 |
| 64 KiB fresh | 71.3580 / 106.2525 | 71.2145 / 106.9180 | 6.5990 / 11.6805 |
| 64 KiB reused | 13.9520 / 21.8300 | 14.0030 / 19.7250 | 1.1915 / 4.6370 |

| [Fast](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 63.1770 / 79.2030 | 60.7570 / 85.6590 | 4.9420 / 8.3490 |
| 3 B reused | 0.4305 / 2.3470 | 0.3690 / 1.6485 | 0.2000 / 1.4710 |
| 64 KiB fresh | 74.1165 / 114.7600 | 72.0060 / 116.5440 | 6.3955 / 12.2080 |
| 64 KiB reused | 13.4920 / 19.7375 | 13.1255 / 17.3840 | 0.8410 / 3.6010 |

Linux x64 Xeon Platinum 8370C on 2026-12-19, CPU 2. The shared VM
reported 54% and 49% steal across release and fast wall runs
respectively in [scheduler counters](scheduling.txt). Tail estimates
are noisy. The guard rejects a measured regression even when the cause
is uncertain. No second confirmation run was eligible.

## Reproduce

Use the [primary tools](../../../README.md#run-the-tests) in a
disposable full checkout with the same dependencies as B17. Goose
uses v2026.6-5 direct Wasm64 and wtime-aot v0.15.0 x64 guard pages.
The control rebuilds `85f34d2092768967f43257693546664268cb207f`,
byte-identical to B19. The independent stock worker uses DD
`ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae`, libcurl 8.14.1 and
OpenSSL 3.5.7. All three use HTTP/1.1, TLS 1.3, X25519, AES-256-GCM,
the same P-256 chain, a Debian 20250419+deb13u1 bundle with the
fixture CA, TCP_NODELAY and no session resumption. Goose checks
the whole file on dispatch. Stock retains its CA cache.

```sh
set -eu
python3 -B tests/dd/check_b17.py
patch --batch --forward --fuzz=0 -p1 < docs/benchmarks/b29/trial.diff
for p in release fast; do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$p" --compare-b20 --count 6 --rounds 3 --costs >"trace-$p.log"
  python3 -B tests/dd/hotspots.py "trace-$p.log"
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$p" --compare-b20 --count 24 --rounds 6 >"wall-$p.log"
  python3 -B tests/dd/b17.py "wall-$p.log"
done
```

The [accounting](../../../tests/dd/hotspots.py) rejects inconsistent
sample counts, impossible clock ranges and missing signature checks.
[Regression checks](../../../tests/dd/check_b17.py) exercise disjoint
slow requests and malformed logs. Only the complete uninstrumented
wall trials count toward the performance target.

[Selected conformance commands](controls.txt) passed in both profiles.
The trial covered good and bad chains, changed trust, deadlines, serial
leases, cancellation without replay, routed IPv6, the four-worker queue
and signed publication. The selected worker also passed the extended
CA boundary cases and the new cost collection. These separate checks
ran concurrently and do not supply timing evidence. The active root
test used a network-isolated Debian container with OpenSSL 3.5.10 as
the stock oracle. The benchmark kept OpenSSL 3.5.7. See the separate
[staged lifecycle result](../b28/README.md) and [production
gates](../../../VERIFICATION.md).
