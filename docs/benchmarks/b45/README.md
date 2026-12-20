# B45 current-toolchain three-arm qualification

**Pure Goose beat native Debian DD/libcurl 8.14.1 / OpenSSL 3.5.10 and the
matched `goosew v2026.6-11 / wtime-aot v0.18.4` control (`e5e40fe`) in all
four B17 workloads (`b17.py --gate`: 4/4 pass).**

Every workload cleared both release latency ratios (`<= 0.95×` vs stock,
`<= 1.00×` vs control), paired round wins (`>= 5/6` vs stock in every cell),
and the fast-profile regression guard (`< 1.05×` vs control). Both Goose arms
continued to compare the entire 222 KiB installed CA bundle plus a separate
1-byte EOF `pread64` before every dispatch while stock retained its CA cache.
Independent deployment review in [SECURITY_REVIEW.md](../../../SECURITY_REVIEW.md)
remains open; no consumer default is changed here.

## Gate summary (CPU 0)

| Release workload | Paired wins vs stock | Release / stock (p50 / p95) | Release / control (p50 / p95) | Fast / control (p50 / p95) | Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| 3 B fresh | 6/6 | 0.772× / 0.769× | 0.972× / 0.970× | 0.964× / 0.966× | Pass |
| 3 B reused | 6/6 | 0.921× / 0.910× | 0.948× / 0.943× | 0.949× / 0.960× | Pass |
| 64 KiB fresh | 6/6 | 0.759× / 0.757× | 0.970× / 0.972× | 0.965× / 0.962× | Pass |
| 64 KiB reused | 6/6 | 0.821× / 0.819× | 0.961× / 0.952× | 0.964× / 0.955× | Pass |

## CPU 0 measurements

Each cell reports the median of six round p50 / nearest-rank p95 latencies in
ms across 24 warm requests per cell per round, rotating all six arm orders on
every request. CPU tables append median peak worker RSS in KiB. [host.txt](host.txt)
and [scheduling.txt](scheduling.txt) record the bare-metal AMD Ryzen 7 3800X
Debian Trixie environment (`steal = 0`), library SHA-256 digests, and CPU 0
counters.

| [Release wall](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.9765 / 0.9905 | 0.9490 / 0.9610 | 1.2290 / 1.2495 |
| 3 B reused | 0.1165 / 0.1235 | 0.1105 / 0.1165 | 0.1200 / 0.1280 |
| 64 KiB fresh | 1.0730 / 1.0870 | 1.0405 / 1.0570 | 1.3705 / 1.3965 |
| 64 KiB reused | 0.2070 / 0.2165 | 0.1990 / 0.2060 | 0.2425 / 0.2515 |

| [Release CPU & RSS](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.5835 / 0.5933 · 9968 | 0.5571 / 0.5672 · 10362 | 0.8136 / 0.8307 · 14986 |
| 3 B reused | 0.0592 / 0.0627 · 11488 | 0.0549 / 0.0586 · 9944 | 0.0608 / 0.0658 · 14674 |
| 64 KiB fresh | 0.6253 / 0.6386 · 10856 | 0.5956 / 0.6068 · 12420 | 0.8979 / 0.9212 · 14812 |
| 64 KiB reused | 0.0973 / 0.1013 · 11486 | 0.0906 / 0.0948 · 11814 | 0.1308 / 0.1380 · 14822 |

| [Fast wall](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.9830 / 0.9965 | 0.9475 / 0.9625 | 1.2320 / 1.2555 |
| 3 B reused | 0.1180 / 0.1240 | 0.1120 / 0.1190 | 0.1200 / 0.1270 |
| 64 KiB fresh | 1.0790 / 1.1000 | 1.0415 / 1.0580 | 1.3685 / 1.3990 |
| 64 KiB reused | 0.2085 / 0.2200 | 0.2010 / 0.2100 | 0.2410 / 0.2535 |

| [Fast CPU & RSS](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.5912 / 0.6018 · 8916 | 0.5564 / 0.5677 · 8130 | 0.8143 / 0.8304 · 14802 |
| 3 B reused | 0.0604 / 0.0653 · 6976 | 0.0558 / 0.0587 · 8674 | 0.0606 / 0.0651 · 14708 |
| 64 KiB fresh | 0.6331 / 0.6459 · 8596 | 0.5965 / 0.6065 · 9670 | 0.8954 / 0.9149 · 14862 |
| 64 KiB reused | 0.0989 / 0.1034 · 9522 | 0.0923 / 0.0958 · 9376 | 0.1293 / 0.1361 · 14840 |

## Driver and crypto trace summary

Separate three-round, six-warm-request traces ([release-trace.txt](release-trace.txt),
[fast-trace.txt](fast-trace.txt)) attribute candidate costs in µs (median of
round medians). All 24 candidate summaries in both profiles use fused hardware
AES-GCM (`open_hw > 0`, `open_ctr = 0`, `open_tag = 0`) and zero fallback
reads (`trust_io = 0`).

| Release workload | `trust_read` | `trust_match` | `verify_p50` | `record_p50` | `open_hw` | `worker_total` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 33.68 | 22.58 | 174.97 | 3.52 | 1.45 | 933.69 |
| 3 B reused | 33.09 | 22.44 | 0.00 | 1.18 | 0.31 | 88.64 |
| 64 KiB fresh | 34.17 | 22.99 | 177.12 | 22.34 | 19.81 | 1013.87 |
| 64 KiB reused | 33.40 | 22.53 | 0.00 | 20.11 | 18.70 | 163.97 |

## What changed relative to `e5e40fe`

- **HTTP/1.1 & driver fast paths**: table-driven `TCHAR`/`TARGET_CHAR` header
  and target validation, division-free base-10 `http1::length`, single-append
  zero-copy complete-line parsing in `feed_capture`, length-dispatched header
  classification, `Snapshot.checked_at` timestamp reuse, fresh `clock_ns()`
  sampling before every blocking poll timeout and fresh connection dispatch,
  and deferred redundant `wait_one(cancel)` on reused TLS writes where
  `await_io(WRITE)` immediately polls `fd`, `cancel`, and `watch_fd` before
  any socket write.
- **Trusted x64 runner fast paths**: CPUID-gated `dd_gcm_init` (AES-128/256
  `aeskeygenassist` + `H`, AES-192 portable fallback), zero-copy 13-arg
  8-way AES-NI CTR `dd_gcm_crypt`, L2/DTLB-hot pre-faulted 64 KiB streaming
  256 B/iter AVX2 `dd_file_equal` (retaining EINTR retry, short-read fallback
  on the same fd, and mandatory 1-byte EOF `pread64`), SWAR `wt_preopen` with
  backslash rejection, and strict page- and load-extent-validated Linux vDSO
  `__vdso_clock_gettime` resolution in the DD worker host clock with automatic
  `SYS_clock_gettime` fallback.

## Reproduce

```sh
set -eu
for profile in release fast; do
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b45 --count 24 --rounds 6 > "${profile}-wall.txt"
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b45 --count 6 --rounds 3 --costs --driver-costs > "${profile}-trace.txt"
done
python3 -B tests/dd/b17.py --gate .
python3 -B tests/dd/hotspots.py release-trace.txt fast-trace.txt
```
