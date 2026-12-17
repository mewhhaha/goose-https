# B17 paired worker results

[Workload, pins and decision rule](../../../SPEC.md#b17-runtime-performance-target) ·
[Findings and reproduction](../../../BENCHMARKS.md#b17-routed-worker) ·
[Provider probe](../b17-provider.txt)

Each trial compares the same three workers. In the logs, `before` is
the retained a143788 worker, `goose` is the experiment named in each
table, and `curl` is DD's independent libcurl reference. Each log starts
with the control commit and the SHA-256 of all three executables. The
experiments were rejected. Neither patch runs in the default build.

Read the first table in each section as follows.

* **First** is median elapsed time for the first command of six new workers,
  including the first handshake and CA load even in the reuse rows.
  Worker startup can overlap this request. No cold disk or process launch
  cost was measured independently.
* **Warm** is p50 / p95 per round, then the median of six rounds for
  each statistic, rounded to 0.001 ms. Each round rotates all six orders
  over 24 requests. Wall includes the driver and loopback peer. CPU uses
  only the client process clock. Peak is median final worker VmHWM,
  including initialization. The two policies use distinct workers.
* **Second table** reports separate instrumented Goose runs in **µs**.
  These are medians of three round medians, six warm calls per round.
  Trust read includes buffer fill and comparison. Feed includes record
  opening and HTTP framing. Timers overlap and must not be added. Open
  AEAD covers all received protected records, including handshake records
  on fresh connections. The raw counters also report record and copy
  sizes, socket waits, key exchange and the P-256 multiplication timers.

Check the uninstrumented tables and paired acceptance rule from the repo root.

```sh
python3 -B tests/dd/check_b17.py
python3 -B tests/dd/b17.py docs/benchmarks/b17/*-wall.txt
```

## Checks on the retained worker

After removing both experiments, a six-request comparison in each
profile produced identical current and control binary hashes and the
same stock hash as these logs. This was an identity check only. The
local direct runs passed the following commands in both profiles.

```sh
set -eu
for profile in fast release; do
  python3 -B tests/test.py --profile "$profile"
  python3 -B tests/wtime/check.py --profile "$profile"
  python3 -B tests/dd/reference.py
  for check in compare distro serial managed routed evp js_fetch; do
    python3 -B "tests/dd/$check.py" --profile "$profile"
  done
  python3 -B tests/dd/active.py --candidate-only --profile "$profile"
  python3 -B tests/dd/persistent.py --profile "$profile" --count 5 --costs
  python3 -B tests/dd/bench.py --profile "$profile" --installed --nodelay on --costs --count 3
  taskset -c 0 python3 -B tests/dd/persistent.py --profile "$profile" --published --compare-routed --count 6
done
python3 -B tests/dd/installed_ec.py
python3 -B tests/dd/evp_reference.py
```

Coverage includes negative certificate and policy cases, partial bodies,
cancellation and deadline handling, rotation, no replay, A/AAAA and a
routed IPv6 GET. Staged native JS fetch ran separately from the timing
loop. The bounded WebCrypto gate checked 38 reference cases, 84 GCM
cases across seven tag sizes, 821 invalid or expired requests and 38
cancellations in each profile.

The stock default trust-store chroot needs libssl3t64 3.5.10. The local
host had 3.5.7, so only the candidate ran that specific test. Stock
with the explicit installed file ran in both profiles. The full SQL
server, external IPv6 routes and production trust services were outside
this trial. Hosted CI was [blocked before execution](https://github.com/mewhhaha/goose-https/actions/runs/50144697992)
by account billing. See the [independent review and deployment gates](../../../VERIFICATION.md).

### decode-release

[Six rounds](decode-release-wall.txt) and [three instrumented rounds](decode-release-trace.txt)

| Response | TLS | Worker | First ms | Warm wall ms | Warm CPU ms | Peak KiB |
|---|---|---|---:|---:|---:|---:|
| 3B | fresh | current | 53.726 | 31.539 / 35.358 | 30.499 / 33.483 | 8568 |
| 3B | fresh | decode | 54.134 | 31.380 / 38.628 | 30.424 / 36.841 | 8502 |
| 3B | fresh | stock | 16.493 | 2.708 / 3.843 | 1.869 / 3.015 | 9508 |
| 3B | reused | current | 50.890 | 1.488 / 2.109 | 1.396 / 1.992 | 8092 |
| 3B | reused | decode | 48.343 | 1.415 / 1.749 | 1.321 / 1.585 | 8024 |
| 3B | reused | stock | 15.139 | 0.165 / 0.368 | 0.108 / 0.258 | 9434 |
| 64KiB | fresh | current | 58.080 | 37.750 / 47.035 | 36.567 / 45.059 | 8708 |
| 64KiB | fresh | decode | 58.120 | 37.819 / 43.260 | 36.659 / 41.404 | 8638 |
| 64KiB | fresh | stock | 14.889 | 3.010 / 4.310 | 2.055 / 3.363 | 9592 |
| 64KiB | reused | current | 54.419 | 7.690 / 10.890 | 7.471 / 10.128 | 8236 |
| 64KiB | reused | decode | 52.141 | 7.559 / 9.499 | 7.345 / 8.942 | 8150 |
| 64KiB | reused | stock | 16.369 | 0.516 / 0.858 | 0.331 / 0.654 | 9528 |

| Response | TLS | Worker | Trust read | Buffer fill | Decoder setup | Chain signature | CertificateVerify | Open AEAD | Feed | Framing |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | current | 1011.271 | 33.102 | 95.718 | 10988.348 | 10399.174 | 87.532 | 378.745 | 5.343 |
| 3B | reused | current | 1054.147 | 32.570 | 98.763 | 0.000 | 0.000 | 12.925 | 24.190 | 4.336 |
| 64KiB | fresh | current | 1049.432 | 34.385 | 96.334 | 11083.970 | 10586.309 | 5972.810 | 6320.827 | 6.298 |
| 64KiB | reused | current | 1121.363 | 38.105 | 99.772 | 0.000 | 0.000 | 5949.910 | 6016.642 | 5.761 |
| 3B | fresh | decode | 1146.324 | 33.175 | 0.454 | 10817.222 | 10390.581 | 86.974 | 419.387 | 5.757 |
| 3B | reused | decode | 1144.193 | 35.469 | 0.283 | 0.000 | 0.000 | 12.976 | 24.849 | 4.194 |
| 64KiB | fresh | decode | 1179.348 | 32.496 | 0.502 | 10884.925 | 10639.017 | 5621.210 | 5987.549 | 6.145 |
| 64KiB | reused | decode | 1202.128 | 39.855 | 0.281 | 0.000 | 0.000 | 6216.979 | 6282.609 | 5.835 |

### decode-fast

[Six rounds](decode-fast-wall.txt) and [three instrumented rounds](decode-fast-trace.txt)

| Response | TLS | Worker | First ms | Warm wall ms | Warm CPU ms | Peak KiB |
|---|---|---|---:|---:|---:|---:|
| 3B | fresh | current | 60.578 | 37.489 / 50.276 | 36.306 / 46.230 | 6048 |
| 3B | fresh | decode | 57.904 | 37.239 / 52.166 | 36.088 / 49.162 | 5988 |
| 3B | fresh | stock | 14.849 | 2.745 / 4.744 | 1.940 / 3.647 | 9508 |
| 3B | reused | current | 57.923 | 1.428 / 2.376 | 1.331 / 2.206 | 5340 |
| 3B | reused | decode | 58.588 | 1.358 / 2.222 | 1.255 / 1.959 | 5282 |
| 3B | reused | stock | 14.231 | 0.166 / 0.392 | 0.112 / 0.275 | 9432 |
| 64KiB | fresh | current | 70.909 | 43.718 / 55.426 | 42.431 / 54.029 | 6184 |
| 64KiB | fresh | decode | 66.519 | 43.294 / 56.711 | 41.990 / 55.104 | 6126 |
| 64KiB | fresh | stock | 15.792 | 3.025 / 4.159 | 2.072 / 2.856 | 9592 |
| 64KiB | reused | current | 66.517 | 8.372 / 9.827 | 8.140 / 9.576 | 5488 |
| 64KiB | reused | decode | 61.576 | 8.338 / 9.450 | 8.114 / 9.208 | 5412 |
| 64KiB | reused | stock | 18.929 | 0.519 / 0.825 | 0.345 / 0.584 | 9528 |

| Response | TLS | Worker | Trust read | Buffer fill | Decoder setup | Chain signature | CertificateVerify | Open AEAD | Feed | Framing |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | current | 1239.666 | 34.666 | 41.472 | 13169.782 | 12570.516 | 100.078 | 425.199 | 6.525 |
| 3B | reused | current | 1196.460 | 29.552 | 39.450 | 0.000 | 0.000 | 14.121 | 26.136 | 4.232 |
| 64KiB | fresh | current | 1350.248 | 32.480 | 41.350 | 13283.461 | 15592.435 | 6603.525 | 6975.789 | 7.305 |
| 64KiB | reused | current | 1274.389 | 39.707 | 40.227 | 0.000 | 0.000 | 6693.953 | 6762.315 | 5.224 |
| 3B | fresh | decode | 1212.051 | 32.281 | 0.461 | 13013.080 | 13630.956 | 101.488 | 422.010 | 6.397 |
| 3B | reused | decode | 1232.639 | 30.620 | 0.352 | 0.000 | 0.000 | 14.505 | 26.177 | 4.202 |
| 64KiB | fresh | decode | 1319.390 | 33.023 | 0.452 | 13004.001 | 13974.021 | 7416.606 | 7861.087 | 7.763 |
| 64KiB | reused | decode | 1289.929 | 38.606 | 0.370 | 0.000 | 0.000 | 6769.934 | 6844.341 | 5.569 |

### read-release

[Six rounds](read-release-wall.txt) and [three instrumented rounds](read-release-trace.txt)

| Response | TLS | Worker | First ms | Warm wall ms | Warm CPU ms | Peak KiB |
|---|---|---|---:|---:|---:|---:|
| 3B | fresh | current | 55.222 | 31.520 / 36.717 | 30.273 / 35.133 | 8570 |
| 3B | fresh | read | 52.854 | 32.495 / 44.159 | 31.441 / 42.415 | 8498 |
| 3B | fresh | stock | 16.235 | 2.629 / 4.380 | 1.802 / 3.471 | 9508 |
| 3B | reused | current | 48.308 | 1.440 / 1.889 | 1.356 / 1.778 | 8088 |
| 3B | reused | read | 49.681 | 1.893 / 2.510 | 1.804 / 2.389 | 8024 |
| 3B | reused | stock | 15.132 | 0.187 / 0.385 | 0.127 / 0.273 | 9432 |
| 64KiB | fresh | current | 61.508 | 37.691 / 55.976 | 36.464 / 53.846 | 8706 |
| 64KiB | fresh | read | 59.756 | 38.659 / 59.258 | 37.493 / 57.770 | 8638 |
| 64KiB | fresh | stock | 17.844 | 3.034 / 4.964 | 2.096 / 3.534 | 9592 |
| 64KiB | reused | current | 57.995 | 7.494 / 10.093 | 7.247 / 9.863 | 8232 |
| 64KiB | reused | read | 58.672 | 8.103 / 10.311 | 7.841 / 10.086 | 8148 |
| 64KiB | reused | stock | 17.292 | 0.515 / 1.025 | 0.342 / 0.673 | 9528 |

| Response | TLS | Worker | Trust read | Buffer fill | Decoder setup | Chain signature | CertificateVerify | Open AEAD | Feed | Framing |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | current | 1128.367 | 34.565 | 96.442 | 10736.531 | 10730.594 | 86.371 | 391.050 | 5.293 |
| 3B | reused | current | 1046.022 | 34.344 | 108.425 | 0.000 | 0.000 | 12.972 | 24.491 | 4.655 |
| 64KiB | fresh | current | 1077.668 | 33.285 | 93.979 | 10956.863 | 11212.249 | 6154.958 | 6546.146 | 6.342 |
| 64KiB | reused | current | 1138.864 | 38.794 | 98.102 | 0.000 | 0.000 | 5825.315 | 5891.400 | 5.217 |
| 3B | fresh | read | 1760.299 | 601.380 | 0.429 | 10907.845 | 10597.945 | 86.810 | 395.091 | 5.316 |
| 3B | reused | read | 1879.045 | 631.106 | 0.257 | 0.000 | 0.000 | 13.061 | 24.052 | 4.279 |
| 64KiB | fresh | read | 1865.023 | 627.664 | 0.403 | 10717.097 | 10823.004 | 5898.096 | 6395.070 | 5.846 |
| 64KiB | reused | read | 1841.809 | 640.835 | 0.299 | 0.000 | 0.000 | 6059.288 | 6126.097 | 5.641 |

### read-fast

[Six rounds](read-fast-wall.txt) and [three instrumented rounds](read-fast-trace.txt)

| Response | TLS | Worker | First ms | Warm wall ms | Warm CPU ms | Peak KiB |
|---|---|---|---:|---:|---:|---:|
| 3B | fresh | current | 57.810 | 36.225 / 46.058 | 35.098 / 44.923 | 6050 |
| 3B | fresh | read | 62.600 | 36.807 / 48.491 | 35.759 / 46.930 | 5986 |
| 3B | fresh | stock | 18.505 | 2.698 / 4.068 | 1.849 / 2.975 | 9508 |
| 3B | reused | current | 58.321 | 1.521 / 2.009 | 1.387 / 1.900 | 5346 |
| 3B | reused | read | 65.168 | 1.608 / 2.174 | 1.503 / 2.057 | 5284 |
| 3B | reused | stock | 17.807 | 0.206 / 0.522 | 0.135 / 0.348 | 9432 |
| 64KiB | fresh | current | 66.952 | 44.165 / 60.057 | 42.878 / 58.844 | 6184 |
| 64KiB | fresh | read | 70.478 | 44.007 / 55.751 | 42.842 / 54.381 | 6124 |
| 64KiB | fresh | stock | 14.857 | 3.034 / 4.538 | 2.090 / 3.168 | 9592 |
| 64KiB | reused | current | 64.227 | 8.509 / 10.600 | 8.252 / 10.291 | 5486 |
| 64KiB | reused | read | 63.836 | 8.688 / 11.227 | 8.461 / 10.983 | 5410 |
| 64KiB | reused | stock | 14.710 | 0.544 / 0.966 | 0.350 / 0.580 | 9528 |

| Response | TLS | Worker | Trust read | Buffer fill | Decoder setup | Chain signature | CertificateVerify | Open AEAD | Feed | Framing |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3B | fresh | current | 1193.838 | 34.708 | 42.312 | 13090.629 | 12531.284 | 95.954 | 421.308 | 5.300 |
| 3B | reused | current | 1352.803 | 37.583 | 40.108 | 0.000 | 0.000 | 14.358 | 26.241 | 3.973 |
| 64KiB | fresh | current | 1189.238 | 33.462 | 41.919 | 13057.008 | 12939.217 | 6780.841 | 7192.074 | 6.084 |
| 64KiB | reused | current | 1253.781 | 37.809 | 40.734 | 0.000 | 0.000 | 6509.602 | 6583.528 | 5.389 |
| 3B | fresh | read | 1356.912 | 201.841 | 0.345 | 13431.210 | 12763.034 | 97.320 | 417.154 | 5.341 |
| 3B | reused | read | 1401.073 | 189.490 | 0.289 | 0.000 | 0.000 | 14.464 | 26.697 | 4.140 |
| 64KiB | fresh | read | 1346.662 | 204.730 | 0.414 | 13075.791 | 12364.268 | 7068.904 | 7406.533 | 6.514 |
| 64KiB | reused | read | 1382.114 | 203.404 | 0.312 | 0.000 | 0.000 | 6933.985 | 7015.069 | 5.316 |
