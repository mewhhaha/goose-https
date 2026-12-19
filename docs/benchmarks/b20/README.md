# B20 public P-256 verification trial

**Stock DD won all four workloads.** The opt-in worker cut fresh TLS latency
in every paired round. The fast 3 B reuse p95 increased 41% and failed the
regression gate. Keep the existing worker selected. The unreviewed verifier
is available only by explicitly requesting the test build.

## Warm worker latency

The values are p50 / p95 in milliseconds, each the median of six round
statistics. The B19 control was rebuilt alongside the candidate. Compare
within a row. The same worker code ran for both response sizes, with a
separate process for each connection policy and cell. Serial reuse is opt-in.

| Profile | Response | TLS | B19 | P-256 trial | DD libcurl | Both lower than B19 |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Release | 3 B | Fresh | 52.2930 / 67.4175 | 25.4670 / 35.2485 | 4.7885 / 7.4885 | 6/6 |
| Release | 3 B | Reused | 0.4805 / 2.8010 | 0.4455 / 2.4490 | 0.1925 / 1.3435 | 3/6 |
| Release | 64 KiB | Fresh | 63.6430 / 89.9500 | 37.2535 / 51.0085 | 5.1285 / 10.3450 | 6/6 |
| Release | 64 KiB | Reused | 12.0305 / 16.0910 | 11.2410 / 14.9600 | 0.7675 / 2.4550 | 3/6 |
| Fast | 3 B | Fresh | 61.1225 / 72.0820 | 28.6755 / 36.0970 | 4.9350 / 8.2050 | 6/6 |
| Fast | 3 B | Reused | 0.4130 / 1.3895 | 0.4170 / 1.9590 | 0.2035 / 1.2065 | 2/6 |
| Fast | 64 KiB | Fresh | 74.9350 / 104.6660 | 41.8405 / 52.2725 | 5.6855 / 8.5550 | 6/6 |
| Fast | 64 KiB | Reused | 13.0105 / 18.0005 | 13.0755 / 15.5620 | 0.7460 / 2.4635 | 1/6 |

[Release wall, CPU, first command and RSS](release-wall.txt) ·
[Fast wall, CPU, first command and RSS](fast-wall.txt) ·
[Separate release trace](release-trace.txt) · [Separate fast trace](fast-trace.txt)

For the 3 B fresh release cell, worker CPU p50 went from 50.321 to
23.699 ms and peak RSS from 8,058 to 8,998 KiB. Stock used 3.477 ms
and 9,508 KiB. The first command, including trust import, took 85.970,
59.919 and 26.395 ms respectively. The release executable grew from
5,051,036 to 6,005,980 bytes. Fast grew from 2,808,908 to 3,345,724.

## Where time went

* In a separate release build with counters, 3 B fresh issuer verification
  fell from 18.849 to 5.315 ms and CertificateVerify from 18.068 to
  5.137 ms. Both checks ran once per fresh connection. Each joint
  multiplication has one clock covering both public inputs. The old
  verifier has distinct generator and peer clocks.
* The two checks alone still took longer than the entire stock request.
  The client also prepares its original hybrid key share. No share or
  verification was removed and no signed result was cached.
* Reused connections invoked neither signature check during timed transfers.
  The reuse results varied across rounds and cannot be attributed to
  faster signature verification. The 3 B release trace spent 181 µs
  reading and checking the CA source. At 64 KiB, record opening took
  10.183 ms, including 9.084 ms in AES counter mode and 1.110 ms in
  tag computation. HTTP framing took 6.8 µs. Independent medians need
  not add up. Instrumentation timings never enter the latency decision.
* The [AES-GCM blocker](../../../SPEC.md#b17-direct-provider-gate) is
  independent of the three integer operations used by P-256. A smaller
  response, a different cipher, ticket resumption or a skipped check would
  change this workload.

## Reproduce

Run from a full checkout at `85f34d2` after [tool setup](../../../README.md#run-the-tests),
[DD dependency setup](../../../README.md#independent-dd-reference) and
[provider setup](../../../SPEC.md#b20-public-p-256-verification). This
2026-12-19 local run used the [B19 stack and package pins](../b19/README.md#reproduction),
a shared Xeon Platinum 8370C Linux x64 VM and CPU 2 for the clients,
driver and server. No simultaneous conformance jobs ran during the timing
matrix. Shared-host scheduling and temperature were uncontrolled.

The [B17 contract](../../../SPEC.md#b17-runtime-performance-target)
requires the same binary POST, headers, response, installed Debian CA
file plus fixture root, HTTP/1.1 and TLS 1.3, P-256 authentication,
X25519, AES-256-GCM, no tickets and TCP_NODELAY. Each arm has one
checked first command followed by 24 timed transfers per round, rotating
all six arm orders. Require 25 full handshakes for fresh and one for
reused. The comparison spans worker command to checked output. JS, DD
queues, DNS and process creation are outside this measurement.

```sh
set -eu
mkdir -p build
for profile in release fast; do
  python3 -B tests/dd/verify_provider.py --profile "$profile"
  for gate in test dd/compare dd/serial dd/managed dd/distro; do
    python3 -B "tests/$gate.py" --public-verify --profile "$profile"
  done
  taskset -c 2 python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-p256 --count 6 --rounds 3 --costs >"build/$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "build/$profile-trace.txt"
  taskset -c 2 python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-p256 --count 24 --rounds 6 >"build/$profile-wall.txt"
  python3 -B tests/dd/b17.py "build/$profile-wall.txt"
done
python3 -B tests/dd/check_b17.py
```

The driver checks the B19 binary hashes at
`be2e630ba02a1b2e87ad060c84818ca4e954e4ff`. It independently builds DD
`ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae` against libcurl 8.14.1 and
OpenSSL 3.5.7. Both Goose arms use the direct Wasm64 and native x64 path
with guard pages. No C helper enters either worker.

## Local result and limits

Both profiles passed the public-vector probe, the independently signed
TLS transcript, good and rejected chain, hostname, time, usage and issuer
fixtures, streaming and framing, four codecs, cancellation, timeout,
pre-dispatch fallback, no replay, installed CA rotation, bounded serial
reuse and four-worker signed-policy tests. No default or consumer changed.
This evaluation does not exercise the opt-in verifier in a deployed DD server.
Hosted CI was unable to start the provider jobs due to account billing.
Keep independent provider, TLS, native code and side-channel review,
deployment trust and time, durability and representative traffic open.
