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
| 3 B fresh | 6/6 | 0.768× / 0.778× | 0.963× / 0.960× | 0.955× / 0.908× | Pass |
| 3 B reused | 5/6 | 0.916× / 0.932× | 0.949× / 0.944× | 0.935× / 1.010× | Pass |
| 64 KiB fresh | 6/6 | 0.759× / 0.786× | 0.975× / 0.941× | 0.965× / 0.960× | Pass |
| 64 KiB reused | 5/6 | 0.826× / 0.884× | 0.969× / 0.903× | 0.961× / 0.937× | Pass |

## CPU 0 measurements

Each cell reports the median of six round p50 / nearest-rank p95 latencies in
ms across 24 warm requests per cell per round, rotating all six arm orders on
every request. CPU tables append median peak worker RSS in KiB. [host.txt](host.txt)
and [scheduling.txt](scheduling.txt) record the bare-metal AMD Ryzen 7 3800X
Debian Trixie environment (`steal = 0`), library SHA-256 digests, and CPU 0
counters.

| [Release wall](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.0840 / 1.1960 | 1.0440 / 1.1485 | 1.3600 / 1.4755 |
| 3 B reused | 0.1270 / 0.1520 | 0.1205 / 0.1435 | 0.1315 / 0.1540 |
| 64 KiB fresh | 1.1775 / 1.3415 | 1.1480 / 1.2630 | 1.5125 / 1.6070 |
| 64 KiB reused | 0.2250 / 0.2875 | 0.2180 / 0.2595 | 0.2640 / 0.2935 |

| [Release CPU & RSS](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.6432 / 0.6809 · 12224 | 0.6085 / 0.6401 · 11278 | 0.8950 / 0.9468 · 14808 |
| 3 B reused | 0.0646 / 0.0762 · 9772 | 0.0596 / 0.0692 · 9006 | 0.0664 / 0.0723 · 14906 |
| 64 KiB fresh | 0.6900 / 0.7428 · 8634 | 0.6547 / 0.6910 · 11446 | 0.9874 / 1.0429 · 14944 |
| 64 KiB reused | 0.1056 / 0.1222 · 10692 | 0.0980 / 0.1129 · 12102 | 0.1406 / 0.1560 · 14876 |

| [Fast wall](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.1030 / 1.2765 | 1.0530 / 1.1595 | 1.3760 / 1.5020 |
| 3 B reused | 0.1315 / 0.1575 | 0.1230 / 0.1590 | 0.1330 / 0.1710 |
| 64 KiB fresh | 1.2085 / 1.3500 | 1.1665 / 1.2960 | 1.5550 / 1.6870 |
| 64 KiB reused | 0.2300 / 0.2850 | 0.2210 / 0.2670 | 0.2650 / 0.2950 |

| [Fast CPU & RSS](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.6552 / 0.7061 · 9206 | 0.6170 / 0.6525 · 8460 | 0.9025 / 0.9563 · 14738 |
| 3 B reused | 0.0667 / 0.0786 · 8390 | 0.0611 / 0.0731 · 9654 | 0.0665 / 0.0762 · 14856 |
| 64 KiB fresh | 0.7075 / 0.7508 · 9722 | 0.6657 / 0.7039 · 10400 | 1.0141 / 1.0684 · 15026 |
| 64 KiB reused | 0.1082 / 0.1254 · 8544 | 0.1007 / 0.1178 · 9042 | 0.1411 / 0.1592 · 15028 |

## Driver and crypto trace summary

Separate three-round, six-warm-request traces ([release-trace.txt](release-trace.txt),
[fast-trace.txt](fast-trace.txt)) attribute candidate costs in µs (median of
round medians). All 24 candidate summaries in both profiles use fused hardware
AES-GCM (`open_hw > 0`, `open_ctr = 0`, `open_tag = 0`) and zero fallback
reads (`trust_io = 0`).

| Release workload | `trust_read` | `trust_match` | `verify_p50` | `record_p50` | `open_hw` | `worker_total` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 38.16 | 25.83 | 191.95 | 3.98 | 1.58 | 1061.50 |
| 3 B reused | 36.33 | 24.30 | 0.00 | 1.33 | 0.35 | 95.71 |
| 64 KiB fresh | 38.60 | 26.11 | 188.93 | 24.26 | 21.32 | 1108.05 |
| 64 KiB reused | 36.60 | 24.60 | 0.00 | 22.02 | 20.42 | 187.39 |

## What changed relative to `e5e40fe`

- **HTTP/1.1 & driver fast paths**: table-driven `TCHAR`/`TARGET_CHAR` header
  and target validation, division-free base-10 `http1::length`, single-append
  zero-copy complete-line parsing in `feed_capture`, length-dispatched header
  classification, `Snapshot.checked_at` and `Lease.prepared_mono` clock reuse,
  and deferred redundant `wait_one(cancel)` on reused TLS writes where
  `await_io(WRITE)` immediately polls `fd`, `cancel`, and `watch_fd` before
  any socket write.
- **Trusted x64 runner fast paths**: CPUID-gated `dd_gcm_init` (AES-128/256
  `aeskeygenassist` + `H`, AES-192 portable fallback), zero-copy 13-arg
  8-way AES-NI CTR `dd_gcm_crypt`, L2/DTLB-hot pre-faulted 64 KiB streaming
  256 B/iter AVX2 `dd_file_equal` (retaining EINTR retry, short-read fallback
  on the same fd, and mandatory 1-byte EOF `pread64`), SWAR `wt_preopen` with
  backslash rejection, and strict-bounds Linux vDSO `__vdso_clock_gettime`
  resolution in the DD worker host clock with automatic `SYS_clock_gettime`
  fallback.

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
