# B25 same-owner response reset

A faster reset reduced the release median by 24.5% for reused 3 B
responses. It failed the [B17 regression guard](../../../SPEC.md#b17-runtime-performance-target)
for both 64 KiB cases. **Keep the existing worker.** Stock libcurl won
every workload. The new [serial regression](../../../tests/dd/serial.py)
remains useful for any later optimization.

## Results

Warm command to checked completion, p50 / nearest-rank p95 in milliseconds.
Each value is the median of six round statistics. Each round measures 24
requests after a separately reported first command. All three arms rotate
order. First command, CPU and peak RSS are in the wall logs.

| Build | Reply | Connection | Existing | Reset trial | DD libcurl |
| --- | --- | --- | ---: | ---: | ---: |
| Release | 3 B | Fresh | 46.9650 / 55.8870 | 46.4365 / 54.6140 | 4.3780 / 9.0785 |
| Release | 3 B | Reused | 0.4290 / 2.3940 | 0.3240 / 1.5945 | 0.1655 / 0.6560 |
| Release | 64 KiB | Fresh | 57.1400 / 73.5445 | 56.4005 / 91.1660 | 4.7670 / 8.6490 |
| Release | 64 KiB | Reused | 10.5400 / 13.9950 | 10.6610 / 14.7405 | 0.6155 / 2.7170 |
| Fast | 3 B | Fresh | 57.9150 / 97.5725 | 56.5600 / 71.7905 | 3.9865 / 7.4840 |
| Fast | 3 B | Reused | 0.3605 / 1.8125 | 0.3565 / 1.5625 | 0.1905 / 1.3795 |
| Fast | 64 KiB | Fresh | 67.7030 / 104.3100 | 67.8560 / 84.9700 | 5.2025 / 9.5720 |
| Fast | 64 KiB | Reused | 12.6940 / 18.7990 | 12.4960 / 18.4915 | 0.6925 / 3.6620 |

[Release wall](release-wall.txt) · [Fast wall](fast-wall.txt) ·
[Release stages](release-trace.txt) · [Fast stages](fast-trace.txt) ·
[CPU counters](scheduling.txt)

In five of six release rounds both reused 3 B statistics improved against
the existing worker. The release 64 KiB p95 increased 23.96% fresh and
5.33% reused. Fast cleared the guard. On this shared Xeon Platinum 8370C,
CPU 2 reported 43.47% and 44.78% steal respectively for release and fast
wall runs. A noisy result cannot justify adoption or prove causality.

## What changed

The [archived patch](reset.diff) resets decoder state only after a completed
response on an eligible lease. It clears bounded lengths and resets each
scalar without reconstructing the decoder. Buffer capacity remains private
to that connection. It also copies a constant zero image into each private
receive buffer. The trial does not wipe retained storage on every request.
Any future use requires review of buffer ownership, retirement and erasure.

Separate instrumented release medians on reused 3 B fell from 15.63 to
0.52 µs for decoder reset and from 44.72 to 3.06 µs for receive setup.
The full trust check still took 167.79 µs. On reused 64 KiB, record opening
took 9,989 µs, including 9,145 µs for AES counter mode. Nested clocks do
not add to independent wall medians.

Both direct profiles passed protocol and serial checks with the trial,
including dirty decoder state, HEAD, alternating long, empty and binary
replies checked against stock, cancellation, timeout, lease retirement
and no replay. The retained regression also repeats the initial short
response and passed with the selected worker.

## Reproduce

Use a disposable full checkout at this checkpoint, the [primary build
instructions](../../../README.md#run-the-tests) and [DD dependencies](../../../README.md#independent-dd-reference).
The original trial used 3d37a97afc59161b24805312c1d191b0dad8320d plus the
patch and serial coverage. The B20 control builds the selected B19 worker.
Use goosew v2026.6-5 direct Wasm64 and wtime-aot v0.15.0 x64 against DD
ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae, libcurl 8.14.1 and OpenSSL
3.5.7. All used CPU 2 on 2026-12-19, the same binary POST, CA bundle,
X25519, TLS 1.3 AES-256-GCM, P-256 chain, TCP_NODELAY and no resumption.
Reuse is opt-in. The peer checks 25 fresh handshakes or one reused
connection per arm per round. JS, queues and process start are excluded.

```sh
set -eu
python3 -B tests/dd/check_b17.py
patch --batch --forward --fuzz=0 -p1 <docs/benchmarks/b25/reset.diff
for profile in release fast; do
  for gate in test dd/serial; do
    python3 -B "tests/$gate.py" --profile "$profile"
  done
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b20 --count 6 --rounds 3 --costs >"build/$profile-trace.txt"
  python3 -B tests/dd/hotspots.py "build/$profile-trace.txt"
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b20 --count 24 --rounds 6 >"build/$profile-wall.txt"
  python3 -B tests/dd/b17.py "build/$profile-wall.txt"
done
```
