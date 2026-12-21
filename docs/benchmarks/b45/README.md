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
| 3 B fresh | 6/6 | 0.739× / 0.728× | 0.920× / 0.912× | 0.920× / 0.926× | Pass |
| 3 B reused | 6/6 | 0.921× / 0.944× | 0.950× / 0.985× | 0.954× / 0.989× | Pass |
| 64 KiB fresh | 6/6 | 0.729× / 0.721× | 0.920× / 0.909× | 0.912× / 0.899× | Pass |
| 64 KiB reused | 6/6 | 0.814× / 0.818× | 0.943× / 0.878× | 0.943× / 0.856× | Pass |

## Repeatability trials on identical binaries (CPU 0)

Three follow-up CPU 0 trials on byte-for-byte identical binaries run during
heavy unrelated workstation contention (load average ~25; R11–R13) passed
`3 B fresh`, `64 KiB fresh`, and `64 KiB reused` in every trial (`3/4` each)
and beat `e5e40fe` in every **release** cell while clearing the `< 1.05×`
fast-profile regression guard (`R12` fast `64 KiB reused` recorded a
control-relative p95 of `1.013×`), but missed the strict `<= 0.950×`
both-percentile stock threshold on `3 B reused`.

Three subsequent consecutive quiet-host CPU 0 trials on the same archived
binaries (`Q1–Q3`, load average ~2.2) passed **all four release workloads
(`4/4`) in 3/3 trials**, winning **72/72** paired release rounds against both
stock `libcurl` and `e5e40fe` (every release/control ratio `<= 0.959×`, every
fast/control ratio `<= 0.954×`, fast 5% regression guard clear in all 3 trials):

| Trial | `3 B fresh` (p50 / p95) | `3 B reused` (p50 / p95, wins) | `64 KiB fresh` (p50 / p95) | `64 KiB reused` (p50 / p95) | Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| Archived R10 | 0.739× / 0.728× | 0.921× / 0.944× (6/6) | 0.729× / 0.721× | 0.814× / 0.818× | 4/4 Pass |
| Follow-up R11 (contended) | 0.730× / 0.729× | 0.932× / **0.977×** (5/6) | 0.721× / 0.715× | 0.819× / 0.819× | 3/4 |
| Follow-up R12 (contended) | 0.744× / 0.718× | 0.937× / **0.961×** (5/6) | 0.718× / 0.744× | 0.817× / 0.835× | 3/4 |
| Follow-up R13 (contended) | 0.755× / 0.739× | **0.964×** / 0.880× (5/6) | 0.721× / 0.757× | 0.845× / 0.851× | 3/4 |
| Quiet-host Q1 | 0.725× / 0.721× | 0.935× / 0.935× (6/6) | 0.719× / 0.712× | 0.819× / 0.823× | 4/4 Pass |
| Quiet-host Q2 | 0.728× / 0.720× | 0.930× / 0.919× (6/6) | 0.720× / 0.720× | 0.808× / 0.817× | 4/4 Pass |
| Quiet-host Q3 | 0.726× / 0.722× | 0.926× / 0.915× (6/6) | 0.717× / 0.717× | 0.807× / 0.795× | 4/4 Pass |

Because `3 B reused` retains the full 222 KiB B19 CA comparison plus 1-byte
EOF check on every dispatch while stock caches its CA bundle, quiet-host
repeatability is established (`Q1–Q3`: 3/3 pass, 72/72 wins) while performance
under heavy workstation contention (`R11–R13`) remains conditional.

## CPU 0 measurements

Each cell reports the median of six round p50 / nearest-rank p95 latencies in
ms across 24 warm requests per cell per round, rotating all six arm orders on
every request. CPU tables append median peak worker RSS in KiB. [host.txt](host.txt)
and [scheduling.txt](scheduling.txt) record the bare-metal AMD Ryzen 7 3800X
Debian Trixie environment (`steal = 0`), library SHA-256 digests, and CPU 0
counters.

| [Release wall](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.0935 / 1.1595 | 1.0065 / 1.0580 | 1.3615 / 1.4540 |
| 3 B reused | 0.1295 / 0.1370 | 0.1230 / 0.1350 | 0.1335 / 0.1430 |
| 64 KiB fresh | 1.1965 / 1.2800 | 1.1010 / 1.1635 | 1.5095 / 1.6145 |
| 64 KiB reused | 0.2350 / 0.2835 | 0.2215 / 0.2490 | 0.2720 / 0.3045 |

| [Release CPU & RSS](release-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.6562 / 0.7127 · 12142 | 0.5648 / 0.6140 · 10492 | 0.9052 / 0.9800 · 14778 |
| 3 B reused | 0.0650 / 0.0683 · 9940 | 0.0603 / 0.0662 · 9490 | 0.0673 / 0.0712 · 14664 |
| 64 KiB fresh | 0.6994 / 0.7647 · 10350 | 0.6060 / 0.6614 · 9760 | 0.9964 / 1.0767 · 14878 |
| 64 KiB reused | 0.1094 / 0.1312 · 9604 | 0.0978 / 0.1129 · 8326 | 0.1472 / 0.1723 · 14916 |

| [Fast wall](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.1165 / 1.1755 | 1.0275 / 1.0890 | 1.3930 / 1.4980 |
| 3 B reused | 0.1305 / 0.1415 | 0.1245 / 0.1400 | 0.1345 / 0.1455 |
| 64 KiB fresh | 1.2580 / 1.3545 | 1.1475 / 1.2180 | 1.5935 / 1.7215 |
| 64 KiB reused | 0.2350 / 0.2805 | 0.2215 / 0.2400 | 0.2715 / 0.3035 |

| [Fast CPU & RSS](fast-wall.txt) | Control (`e5e40fe`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.6760 / 0.7308 · 6752 | 0.5839 / 0.6337 · 7954 | 0.9240 / 1.0071 · 14736 |
| 3 B reused | 0.0667 / 0.0723 · 8496 | 0.0620 / 0.0706 · 7374 | 0.0675 / 0.0723 · 14702 |
| 64 KiB fresh | 0.7528 / 0.8190 · 8504 | 0.6516 / 0.7097 · 10362 | 1.0547 / 1.1673 · 14902 |
| 64 KiB reused | 0.1114 / 0.1288 · 7738 | 0.0990 / 0.1089 · 11274 | 0.1442 / 0.1651 · 14844 |

## Driver and crypto trace summary

Separate three-round, six-warm-request traces ([release-trace.txt](release-trace.txt),
[fast-trace.txt](fast-trace.txt)) attribute candidate costs in µs (median of
round medians). All 24 candidate summaries in both profiles use fused hardware
AES-GCM (`open_hw > 0`, `open_ctr = 0`, `open_tag = 0`) and zero fallback
reads (`trust_io = 0`).

| Release workload | `trust_read` | `trust_match` | `verify_p50` | `record_p50` | `open_hw` | `worker_total` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 52.66 | 34.79 | 157.51 | 6.07 | 2.58 | 1173.49 |
| 3 B reused | 39.24 | 26.81 | 0.00 | 1.45 | 0.38 | 104.82 |
| 64 KiB fresh | 49.15 | 32.44 | 205.55 | 34.66 | 29.89 | 1568.37 |
| 64 KiB reused | 41.61 | 28.15 | 0.00 | 19.55 | 17.67 | 199.48 |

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
  `dd_gcm_crypt` with single-pass stitched 8-way AES-NI CTR + 8-way aggregated
  Karatsuba PCLMULQDQ on decrypt records `>= 256 B` (retaining CT tag verify,
  full-buffer zeroization on auth failure, and complete 416 B + 16 XMM wipe),
  public-only B20 `dd_p256_shamir` with branchless `cmov` field add/sub/reduce,
  register-only field arithmetic in `sub_dbl`/`dbl2`/`dbl3`/`tri` (with
  `sub_tri` temporarily keeping its source pointer at `[RBP+1184]`), and
  CPUID-gated BMI2+ADX register-rotated Montgomery reduction, L2/DTLB-hot
  pre-faulted 64 KiB streaming 256 B/iter AVX2 `dd_file_equal` (retaining EINTR
  retry, short-read fallback on the same fd, and mandatory 1-byte EOF
  `pread64`), SWAR `wt_preopen` with backslash rejection, strict page- and
  load-extent-validated Linux vDSO `__vdso_clock_gettime` resolution with
  `SYS_clock_gettime` fallback, and synced `goose-linux` (`c13dccc`) +
  `goose-codecs` (`baa16c8`; updating `deflate.goose` from `b6127f2` to
  `baa16c8` produces byte-for-byte identical B45 worker binaries because the
  HTTP worker imports only decoding paths).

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
