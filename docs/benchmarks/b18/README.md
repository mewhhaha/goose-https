# B18 measurements

[Performance contract](../../../SPEC.md#b17-runtime-performance-target) ·
[Findings](../../../BENCHMARKS.md#b18-decoder-setup-and-record-costs) ·
[Provider results](../b18-provider.txt)

The **lean** trial is the new worker. The other three trials failed
the release regression guard. Each trial compares the previous Goose
worker (`before`), its candidate (`goose`) and native DD (`curl`).
The archived a143788 control and 065c0ef have identical worker sources.
The driver checks the control hash. Every log starts with the commit
and executable SHA-256 values.

| Trial | Changes from control | CPU | Release decision |
| --- | --- | ---: | --- |
| [readers](#readers-release) | Construct just the selected reader | 0 | Reject, fresh 3 B p95 +6.67% |
| [pages](#pages-release) | Readers plus comparing CA pages while reading | 0 | Reject, reused 64 KiB p95 +25.96% |
| [outline](#outline-release) | Pages plus shared generated setup code | 2 | Reject, reused 64 KiB p95 +13.76% |
| [lean](#lean-release) | Readers plus shared setup code, original trust handling | 2 | Both profiles clear guard, stock wins |

The Linux 6.18.64 x86-64 VM exposed five logical CPUs and a four-CPU
quota on a Xeon Platinum 8370C. The second pair used CPU 2 after wide
swings on CPU 0. Each comparison pins the driver, server and all three
arms to one CPU. Host load varied and some compatibility checks ran on
other CPUs, including during the lean fast run. Compare **within** a
trial and profile only. These are local results. Small changes and p95
estimates from 24 calls can be noisy.

## Reproduction

Use a full checkout, the [pinned direct tools](../../../README.md#run-the-tests)
and [DD dependencies](../../../README.md#independent-dd-reference).
The driver builds DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae with GCC
14.2 and Debian libcurl4t64 8.14.1-2+deb13u7 and libssl3t64
3.5.7-1~deb13u3. All arms use the Debian 20250419+deb13u1 bundle plus
the same ephemeral test CA, X25519, TLS 1.3 AES-256-GCM, P-256
authentication, TCP_NODELAY and no session resumption. Goose rereads
the file per dispatch. Stock may use its normal CA cache. The server
checks request headers, binary POST, SNI, ALPN and handshake counts.
The driver checks URL, status, ordered headers, body bytes and no
extra connections. Reuse is serial and opt-in.

Run from the root of the new checkout to repeat **lean**.

```sh
set -eu
cpu=2
for profile in release fast; do
  taskset -c "$cpu" python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 24 --rounds 6 >"build/$profile-wall.txt"
  python3 -B tests/dd/b17.py "build/$profile-wall.txt"
  taskset -c "$cpu" python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 6 --rounds 3 --costs >"build/$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "build/$profile-trace.txt"
done
```

For a rejected build use a **separate disposable checkout** of
065c0ef9787ec3387a04fde92a0fbea0dd133bc4 and apply [readers.diff](readers.diff)
or [pages.diff](pages.diff) from this directory. For **outline** apply
[outline.diff](outline.diff) after pages. Run the same measurement commands
with the indicated CPU. Run the report tools from the new checkout.
The historical readers build predates separate tag and counter timers.
Its trace supports the combined record timing only. The archived patches
include the matching staged cancellation hook, outside the timed worker.

```sh
python3 -B tests/dd/b17.py docs/benchmarks/b18/*-wall.txt
python3 -B tests/dd/hotspots.py docs/benchmarks/b18/lean-*-trace.txt
```

## Local conformance

The [B18 checks](../../../SPEC.md#b18-selection-and-measurement) passed
in fast and release builds on direct goosew → wtime-aot. On the 3 B
reuse workload both median wall and CPU time fell in all six paired
rounds in each profile. The evidence checker verifies this and the
regression guard against the saved runs. Stock won every workload.

* DD worker comparisons covered certificate and hostname rejection,
  rotation, short responses, all four codings, cumulative limits,
  cancellation, timeouts and no replay. The serial tests exercised
  split headers, issuer expiry and same-size trust changes.
* The native JS checks exercised DNS and address policy, fetch,
  WebCrypto, queued and active aborts and slot retirement. Core streaming
  and the wtime bridge also passed.
* The combined staged event loop passed with vendored dependency
  manifests in both guest modes. Ten complete TLS replies matched
  libcurl and five truncations failed as required. Simultaneous
  cancellation and reset, bounded delivery, restart and route rollback
  passed. The staged cancellation hook was updated for the two-result
  I/O helper before rerunning this gate.

This run used explicit CA files for stock comparisons. Only the Goose
arm of the active distro test ran locally. Its separate stock-default
test requires libssl3t64 3.5.10-1~deb13u1. Live SQL, public-route
performance and production approval remain outside this measurement.
See the [release matrix](../../../VERIFICATION.md).

## Reading the results

The first table per trial shows warm wall **p50 / p95 in ms** from
command submission to checked binary reply. It excludes process startup,
JS, queues and DNS. Use the median of six round statistics for each
column. Each round measures 24 calls per arm in all six permutations
after one separately reported first request per worker. Fresh uses 25
handshakes, reuse one. Both lower counts rounds where candidate p50
and p95 were both below the old worker. The wall files also report
first command latency including initial trust load, process CPU p50/p95
and peak RSS in KiB. They do not measure cold boot or cold disk.

The second table shows **candidate timings in µs** from three separate
instrumented rounds with six calls each. Each number is the median of
round medians. Setup sums the content and reader setup medians within
each round. In the new worker it includes header selection. Record open
includes tag calculation and the AES-CTR call. The tag and CTR clocks
only surround the original calls in disposable profiling builds.
Timers overlap, so do not sum them or subtract them from wall times.
A dash means unmeasured.

### readers-release

[Six paired rounds](readers-release-wall.txt) and [instrumented runs](readers-release-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 35.6705 / 47.7630 | 35.4870 / 50.9480 | 2.8490 / 4.4785 | -0.51% / +6.67% | 2/6 |
| 3B | reused | 1.6220 / 2.2820 | 1.3820 / 2.1105 | 0.1495 / 0.4935 | -14.80% / -7.52% | 4/6 |
| 64KiB | fresh | 41.7455 / 53.3720 | 42.3270 / 56.9270 | 3.1120 / 4.7240 | +1.39% / +6.66% | 1/6 |
| 64KiB | reused | 8.4940 / 9.8725 | 7.8820 / 10.6570 | 0.4885 / 0.9035 | -7.21% / +7.95% | 4/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1352.067 | 1.509 | 13284.817 | 12908.722 | 87.781 | — | — | 5.237 |
| 3B | reused | 1359.539 | 1.063 | 0.000 | 0.000 | 12.655 | — | — | 3.745 |
| 64KiB | fresh | 1273.418 | 1.385 | 13137.260 | 12674.306 | 6590.089 | — | — | 6.159 |
| 64KiB | reused | 1166.178 | 0.979 | 0.000 | 0.000 | 6183.216 | — | — | 4.827 |

### readers-fast

[Six paired rounds](readers-fast-wall.txt) and [instrumented runs](readers-fast-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 40.9885 / 54.0075 | 41.1270 / 53.6695 | 2.8755 / 3.8365 | +0.34% / -0.63% | 1/6 |
| 3B | reused | 1.6510 / 2.1235 | 1.4125 / 1.9375 | 0.1730 / 0.3705 | -14.45% / -8.76% | 4/6 |
| 64KiB | fresh | 48.5495 / 61.6595 | 48.9175 / 61.1620 | 3.2825 / 5.1890 | +0.76% / -0.81% | 1/6 |
| 64KiB | reused | 9.3930 / 12.0155 | 9.0865 / 11.3775 | 0.4830 / 0.8220 | -3.26% / -5.31% | 3/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1301.740 | 1.202 | 14255.259 | 14498.730 | 96.817 | — | — | 5.262 |
| 3B | reused | 1205.992 | 0.811 | 0.000 | 0.000 | 13.832 | — | — | 3.780 |
| 64KiB | fresh | 1315.429 | 0.945 | 14604.434 | 14267.420 | 7155.965 | — | — | 5.906 |
| 64KiB | reused | 1616.714 | 0.898 | 0.000 | 0.000 | 7402.850 | — | — | 5.210 |

### pages-release

[Six paired rounds](pages-release-wall.txt) and [instrumented runs](pages-release-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 42.4555 / 63.0210 | 42.4460 / 62.0285 | 3.5060 / 7.4085 | -0.02% / -1.57% | 2/6 |
| 3B | reused | 1.7910 / 3.3940 | 1.5120 / 2.1425 | 0.2165 / 0.5300 | -15.58% / -36.87% | 5/6 |
| 64KiB | fresh | 49.8115 / 90.8875 | 50.0765 / 96.6290 | 4.1315 / 8.8215 | +0.53% / +6.32% | 1/6 |
| 64KiB | reused | 11.4400 / 15.7690 | 11.1815 / 19.8625 | 0.5755 / 2.3120 | -2.26% / +25.96% | 2/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1503.597 | 1.338 | 12959.676 | 13765.182 | 88.083 | 28.628 | 54.478 | 5.377 |
| 3B | reused | 1198.092 | 0.799 | 0.000 | 0.000 | 12.823 | 4.652 | 7.259 | 3.463 |
| 64KiB | fresh | 1307.562 | 1.263 | 11583.127 | 11389.086 | 6406.743 | 856.861 | 5660.577 | 5.415 |
| 64KiB | reused | 1080.299 | 0.967 | 0.000 | 0.000 | 6582.041 | 801.080 | 5837.645 | 4.795 |

### pages-fast

[Six paired rounds](pages-fast-wall.txt) and [instrumented runs](pages-fast-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 42.4180 / 52.1135 | 43.4900 / 57.1485 | 2.9355 / 4.7405 | +2.53% / +9.66% | 0/6 |
| 3B | reused | 1.7115 / 2.5445 | 1.5530 / 2.4520 | 0.1865 / 0.4335 | -9.26% / -3.64% | 5/6 |
| 64KiB | fresh | 51.5080 / 64.7105 | 51.0365 / 74.3200 | 3.4385 / 5.6335 | -0.92% / +14.85% | 2/6 |
| 64KiB | reused | 10.1135 / 12.7260 | 9.7845 / 14.5995 | 0.5880 / 1.2635 | -3.25% / +14.72% | 2/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1388.299 | 1.463 | 14641.205 | 15297.236 | 99.972 | 31.248 | 61.456 | 5.566 |
| 3B | reused | 1470.953 | 0.868 | 0.000 | 0.000 | 14.684 | 5.145 | 8.216 | 3.768 |
| 64KiB | fresh | 1300.109 | 1.247 | 15212.141 | 15612.421 | 8001.519 | 960.842 | 6956.212 | 6.021 |
| 64KiB | reused | 1360.495 | 1.053 | 0.000 | 0.000 | 7316.101 | 885.406 | 6220.823 | 5.593 |

### outline-release

[Six paired rounds](outline-release-wall.txt) and [instrumented runs](outline-release-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 32.0760 / 43.6835 | 31.6665 / 38.2160 | 2.6000 / 3.7665 | -1.28% / -12.52% | 5/6 |
| 3B | reused | 1.5035 / 2.1165 | 1.3820 / 1.9065 | 0.1620 / 0.5450 | -8.08% / -9.92% | 4/6 |
| 64KiB | fresh | 38.9540 / 56.0285 | 38.7940 / 49.9970 | 2.9430 / 4.0725 | -0.41% / -10.77% | 2/6 |
| 64KiB | reused | 7.6875 / 8.7325 | 7.4570 / 9.9340 | 0.4885 / 0.7765 | -3.00% / +13.76% | 3/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1620.527 | 2.074 | 25208.088 | 22481.964 | 160.830 | 51.331 | 100.978 | 7.814 |
| 3B | reused | 1777.160 | 1.676 | 0.000 | 0.000 | 22.228 | 7.734 | 12.785 | 6.599 |
| 64KiB | fresh | 1951.040 | 1.845 | 27397.961 | 25325.727 | 14627.599 | 1732.901 | 12652.242 | 9.104 |
| 64KiB | reused | 1787.022 | 1.574 | 0.000 | 0.000 | 15072.488 | 2015.054 | 13148.683 | 8.035 |

### outline-fast

[Six paired rounds](outline-fast-wall.txt) and [instrumented runs](outline-fast-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 46.6685 / 59.4040 | 44.8935 / 56.8190 | 3.4150 / 6.2185 | -3.80% / -4.35% | 5/6 |
| 3B | reused | 1.8220 / 3.5445 | 1.6820 / 3.0680 | 0.2160 / 0.7900 | -7.68% / -13.44% | 4/6 |
| 64KiB | fresh | 54.8220 / 70.8060 | 54.2740 / 70.2680 | 3.4365 / 5.7285 | -1.00% / -0.76% | 3/6 |
| 64KiB | reused | 10.2745 / 14.0620 | 10.2195 / 13.7875 | 0.5370 / 1.6105 | -0.54% / -1.95% | 4/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1678.749 | 1.459 | 14178.246 | 13368.840 | 99.885 | 30.791 | 64.023 | 5.413 |
| 3B | reused | 1124.943 | 0.837 | 0.000 | 0.000 | 14.754 | 5.145 | 8.492 | 3.515 |
| 64KiB | fresh | 1370.985 | 1.114 | 18926.424 | 18234.833 | 9368.922 | 848.440 | 8033.251 | 6.056 |
| 64KiB | reused | 1532.069 | 1.060 | 0.000 | 0.000 | 8654.359 | 954.177 | 7451.975 | 4.990 |

### lean-release

[Six paired rounds](lean-release-wall.txt) and [instrumented runs](lean-release-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 35.0670 / 50.5900 | 34.7025 / 47.3425 | 2.8980 / 5.0085 | -1.04% / -6.42% | 3/6 |
| 3B | reused | 1.5695 / 2.7375 | 1.4265 / 2.8280 | 0.1750 / 0.4240 | -9.11% / +3.31% | 4/6 |
| 64KiB | fresh | 42.7490 / 59.4965 | 42.0705 / 53.3335 | 3.3230 / 4.5155 | -1.59% / -10.36% | 2/6 |
| 64KiB | reused | 8.2240 / 11.4735 | 8.1040 / 11.7175 | 0.5325 / 1.1005 | -1.46% / +2.13% | 2/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1219.718 | 1.553 | 13010.302 | 12471.981 | 89.968 | 30.069 | 54.727 | 5.149 |
| 3B | reused | 1612.405 | 1.320 | 0.000 | 0.000 | 13.530 | 5.166 | 7.330 | 4.355 |
| 64KiB | fresh | 1370.396 | 1.402 | 12947.265 | 12556.788 | 6442.824 | 763.446 | 5471.312 | 6.228 |
| 64KiB | reused | 1290.305 | 1.033 | 0.000 | 0.000 | 6619.559 | 686.732 | 5808.789 | 5.021 |

### lean-fast

[Six paired rounds](lean-fast-wall.txt) and [instrumented runs](lean-fast-trace.txt)

| Body | TLS | Current | Candidate | Stock | Candidate vs current p50 / p95 | Both lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3B | fresh | 40.9280 / 67.6730 | 40.3125 / 59.1495 | 2.9035 / 4.4670 | -1.50% / -12.60% | 1/6 |
| 3B | reused | 1.6200 / 2.7845 | 1.4870 / 2.3030 | 0.1790 / 0.4405 | -8.21% / -17.29% | 4/6 |
| 64KiB | fresh | 52.5005 / 84.6375 | 53.9985 / 81.9150 | 3.0430 / 5.0720 | +2.85% / -3.22% | 2/6 |
| 64KiB | reused | 9.7500 / 16.1655 | 9.8885 / 16.0645 | 0.5190 / 1.7590 | +1.42% / -0.62% | 1/6 |

| Body | TLS | Trust check | Setup | Chain signature | CertificateVerify | Record open | Tag | CTR | HTTP framing |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | 1283.041 | 1.380 | 13018.790 | 14194.590 | 110.694 | 32.322 | 70.605 | 6.785 |
| 3B | reused | 1735.730 | 1.179 | 0.000 | 0.000 | 25.188 | 8.575 | 15.286 | 5.914 |
| 64KiB | fresh | 1910.819 | 1.440 | 26456.029 | 27758.953 | 14135.887 | 1738.423 | 12242.330 | 8.398 |
| 64KiB | reused | 1217.348 | 1.222 | 0.000 | 0.000 | 8060.598 | 774.078 | 7071.939 | 5.023 |
