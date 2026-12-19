# B19 • Full CA check on the trusted DD worker

[Contract](../../../SPEC.md#b19-exact-ca-file-comparison) · [Hotspots](../../../BENCHMARKS.md#b19-exact-ca-file-comparison) · [Provider check](../b18-provider.txt)

The previous worker is [63274a2](https://github.com/mewhhaha/goose-https/commit/63274a22d6952491281f9822cad662fe4f8d37d6).
The candidate uses one trusted Goose call to compare a pinned regular
file to a worker-owned byte snapshot. Both check every source byte and
EOF on every dispatch. The stock process builds DD's actual curl.c and
can use libcurl's normal CA cache. The test deliberately preserves both
clients' policies.

## Warm release workers

Median of six round p50 / p95 values, milliseconds. The last column
counts rounds with **both** candidate statistics below the prior worker.
Stock won each cell. The fresh 3 B p95 increased 4.21% despite the
median gain. The sample size makes small differences hard to interpret.

| Response | Connection | Previous | Candidate | Native DD | Both lower |
| --- | --- | ---: | ---: | ---: | ---: |
| 3 B | Fresh | 35.1660 / 48.7205 | 33.4380 / 50.7720 | 2.9335 / 5.6610 | 5/6 |
| 3 B | Reused | 1.3650 / 2.3060 | 0.3780 / 0.7240 | 0.1570 / 0.3590 | 6/6 |
| 64 KiB | Fresh | 43.1965 / 66.0195 | 42.9120 / 62.2270 | 3.3955 / 6.3505 | 4/6 |
| 64 KiB | Reused | 8.7055 / 12.3265 | 7.4955 / 10.3115 | 0.5030 / 1.1560 | 5/6 |

[Release wall and CPU samples](release-wall.txt) · [Separate stage timings](release-trace.txt)

## Warm fast workers

| Response | Connection | Previous | Candidate | Native DD | Both lower |
| --- | --- | ---: | ---: | ---: | ---: |
| 3 B | Fresh | 53.2350 / 80.7415 | 54.5300 / 74.9180 | 3.5560 / 6.2425 | 3/6 |
| 3 B | Reused | 1.4040 / 3.1630 | 0.3830 / 1.0955 | 0.1540 / 0.6235 | 6/6 |
| 64 KiB | Fresh | 53.5335 / 100.7695 | 54.3900 / 101.2810 | 3.6725 / 7.7105 | 2/6 |
| 64 KiB | Reused | 12.9370 / 18.7350 | 11.3320 / 17.3910 | 0.6770 / 1.7020 | 6/6 |

[Fast wall and CPU samples](fast-wall.txt) · [Separate stage timings](fast-trace.txt)

Both fast fresh medians increased, by 2.43% and 1.60%. Neither profile
crossed the 5% regression limit. In both profiles reused 3 B and 64 KiB
improved on both statistics in at least five rounds relative to B18.

## Reproduction

Use a full checkout with the [primary tools](../../../README.md#run-the-tests)
and [DD dependencies](../../../README.md#independent-dd-reference). Use
goosew v2026.6-5 direct Wasm64 and wtime-aot v0.15.0 x64 with guard pages.
The driver checks the B18 binary SHA-256 for each profile and trace mode.
It independently builds DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae
with GCC 14.2, libcurl4t64 8.14.1-2+deb13u7 and libssl3t64
3.5.7-1~deb13u3. This run used logical CPU 2 on a shared Linux x86-64
Xeon Platinum 8370C VM with four CPUs of quota. The driver, all clients
and peer shared that affinity. Some conformance checks ran on other CPUs
during profiling. Host load varied.

```sh
set -eu
mkdir -p build
for profile in release fast; do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b18 --count 24 --rounds 6 >"build/$profile-wall.txt"
  python3 -B tests/dd/b17.py "build/$profile-wall.txt"
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b18 --count 6 --rounds 3 --costs >"build/$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "build/$profile-trace.txt"
done
```

All arms send the same three-byte POST, use the same Debian 20250419+deb13u1
CA file plus fixture root, HTTP/1.1, TLS 1.3, X25519, AES-256-GCM,
P-256 authentication, SNI, TCP_NODELAY and no session resumption. Each
round rotates all six orders for 24 warm requests per arm, following
one separate checked first call with initial trust load. Fresh means 25
handshakes per arm, opt-in reuse one. The driver checks status, headers,
body, URL, connection count and record shape. The timer spans worker
command through checked response. Startup, DD JSON, queues, DNS and JS
are outside these measurements. First-command samples, CPU p50/p95
and peak RSS appear separately in the wall logs. Cold storage was
not measured. The release executable grew from 5,046,876 to 5,051,036
bytes. Instrumented timings are separate medians in microseconds.

To verify the archived evidence without recompiling, run

```sh
python3 -B tests/dd/check_b17.py
python3 -B tests/dd/b17.py docs/benchmarks/b19/*-wall.txt
python3 -B tests/dd/hotspots.py docs/benchmarks/b19/*-trace.txt
```

## Rejected receive buffer change

A second trial copied a fixed zero image into each new socket buffer.
The [release run](rejected/release-wall.txt) increased fresh 3 B p50
by 6.59% versus the paired B18 arm. That fails the 5% regression guard.
The [fast run](rejected/fast-wall.txt) cleared the guard. Neither beat
stock. These trials shared a busy host with other conformance checks.
They justify excluding the change from this checkpoint. They cannot
isolate the cause of the fresh regression. To reproduce, apply
[constant.diff](rejected/constant.diff) to a disposable B19 checkout
and repeat the measurement above.

## Local conformance and cold server limitation

The [worker checkpoint](https://github.com/mewhhaha/goose-https/commit/6c6efc2a47a66fba961141aa0687283a5f367585)
passed direct fast and release worker tests for stock response parity,
certificate rejection, exact file checks through 1 MiB, rotation, serial
reuse, cancellation, DNS, IPv6, native JS fetch, WebCrypto and queue
bounds. The active distro policy run used `--candidate-only`. The stock
default chroot needs libssl3t64 3.5.10-1~deb13u1. The explicit-CA stock
comparisons ran on 3.5.7. Repeating the provider probe reproduced the
[same six vector passes and 18 blocked builds](../b18-provider.txt).
[Hosted CI](https://github.com/mewhhaha/goose-https/actions/runs/50478974186)
could not start either job due to account billing.

**The fast staged server gate remains blocked.** This gate uses restored
DD routes and signed publication, separate from the optimized explicit
file path. Both profiles initially failed during the three-second
partition lease when run concurrently. Release subsequently passed in
isolation in both guest modes, including the ten complete matches, five
truncations, cancellation, partial writes, resets and no-replay checks.
An isolated fast run passed partition but disconnected before the first
reply on the expiry case. The timed fast run on CPUs 0 and 1 exited with
code 2 before readiness. It logged

```text
public launch partition lease_ms 3000 ready_ms None first_reply_ms None elapsed_ms 3200.62
```

[The timing hook](../../../tests/dd/lifecycle.py) measures from the
existing supervisor launch call through verified server readiness and
the first restored route reply. The original lease, assertions and
retirement budget still apply. A missing readiness or reply is a failure.
Repeat each command alone after the [direct tool setup](../../../README.md#run-the-tests).

```sh
taskset -c 0,1 python3 -uB tests/dd/combined.py --profile fast --vendored
python3 -uB tests/dd/combined.py --profile release --vendored
```

A separate diagnostic timed ordinary authorized cold launches to the
first checked reply, using the existing default grant, alternating
B18, B19, B19, B18. The two fast observations were 2,723 and 3,909 ms
for B18 and 2,552 and 3,081 ms for B19. Both can take longer than the
partition lease. The sample is too small to attribute the failure to
the new worker or to establish a startup improvement. It does not
satisfy the short-lease gate. Profile route restoration, Scriptw startup
and worker creation separately before changing the staged startup path.
Keep the admission deadline and reject late publication. This checkpoint
does not approve deployment or establish independent security review.
