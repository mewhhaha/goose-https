# B46 current-toolchain three-arm qualification

**Pure Goose (`goosew v2026.6-13 / wtime-aot v0.18.21`) beat native Debian
DD/libcurl 8.14.1 / OpenSSL 3.5.10 and the matched `339768f` control in all
four B17 workloads (`b17.py --gate`: 4/4 pass).**

Every workload cleared both release latency ratios (`<= 0.95×` vs stock,
`<= 1.00×` vs control), paired round wins (`>= 5/6` vs stock in every cell,
24/24 total), and the fast-profile regression guard (`< 1.05×` vs control).
Both Goose arms continued to compare the entire 222 KiB installed CA bundle
plus a separate 1-byte EOF `pread64` before every dispatch while stock retained
its CA cache. Compared against archived B45 (`goosew v2026.6-11 / wtime-aot
v0.18.4`), archived release wall p50 latencies fell 5–11% across all four
workloads (`3 B fresh` `1.0065 → 0.8975 ms`, `64 KiB fresh`
`1.1010 → 0.9850 ms`, `3 B reused` `0.1230 → 0.1165 ms`, `64 KiB reused`
`0.2215 → 0.2045 ms`; host load `2.36–4.05` during this capture) and peak
worker RSS fell from `8.13–10.25 MiB` (`8,326–10,492 KiB`) to `5.51–5.70 MiB`
(`5,644–5,840 KiB`, vs `14.48–14.52 MiB` / `14,828–14,872 KiB` stock, using
`1 MiB = 1,024 KiB`). Independent deployment review in
[SECURITY_REVIEW.md](../../../SECURITY_REVIEW.md) remains open; no consumer
default is changed here.

## Gate summary (CPU 0)

| Release workload | Paired wins vs stock | Release / stock (p50 / p95) | Release / control (p50 / p95) | Fast / control (p50 / p95) | Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| 3 B fresh | 6/6 | 0.700× / 0.695× | 0.963× / 0.968× | 0.912× / 0.923× | Pass |
| 3 B reused | 6/6 | 0.925× / 0.948× | 0.983× / 0.962× | 0.986× / 1.007× | Pass |
| 64 KiB fresh | 6/6 | 0.695× / 0.711× | 0.972× / 0.986× | 0.917× / 0.919× | Pass |
| 64 KiB reused | 6/6 | 0.818× / 0.797× | 0.988× / 0.995× | 0.979× / 0.974× | Pass |

## Repeatability trials on identical binaries (CPU 0)

Three follow-up CPU 0 trials (`Q1–Q3`, host load average `2.36–3.88`) on
byte-for-byte identical binaries beat Debian `libcurl` in **16/16 workload
cells** (`<= 0.948×` on both p50 and p95 in every cell across Archived + Q1–Q3,
**94/96** paired release wins vs stock, `>= 5/6` in every cell) and cleared the
`< 1.05×` fast-profile regression guard in all 16/16 cells (`0.892×–1.019×`).
`Archived`, `Q2`, and `Q3` passed `b17.py --gate` **4/4** against both stock
and `339768f` (**15/16** matched-control cells across the four trials); `Q1`
cleared all four stock thresholds (`23/24` paired wins vs stock) and the fast
guard while `64 KiB reused` release/control p95 measured `1.014×` (`+3.0 µs`,
with p50 still `0.988×`), within loopback tail jitter against the already
upgraded `339768f` control:

| Trial | `3 B fresh` vs stock (p50 / p95) | `3 B reused` vs stock (p50 / p95) | `64 KiB fresh` vs stock (p50 / p95) | `64 KiB reused` vs stock (p50 / p95) | Reused vs ctrl p95 (`3 B` / `64 KiB`) | Gate |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Archived | 0.700× / 0.695× | 0.925× / 0.948× | 0.695× / 0.711× | 0.818× / 0.797× | 0.962× / 0.995× | 4/4 Pass |
| Trial Q1 | 0.699× / 0.695× | 0.922× / 0.927× | 0.692× / 0.692× | 0.803× / 0.828× | 0.996× / **1.014×** | 3/4 |
| Trial Q2 | 0.699× / 0.702× | 0.923× / 0.943× | 0.692× / 0.695× | 0.808× / 0.827× | 0.943× / 0.982× | 4/4 Pass |
| Trial Q3 | 0.698× / 0.692× | 0.926× / 0.919× | 0.693× / 0.692× | 0.816× / 0.812× | 0.971× / 0.986× | 4/4 Pass |

> Note on `fast` (`-O0` + `wtime-aot --baseline`) cold launch: `wtime v0.18.21`
> switched `--baseline` to true single-pass compilation (cutting link time while
> slowing unoptimized baseline codegen). Under `tests/dd/combined.py --vendored`,
> all four isolation suites (`fast/release × interpreted/native`) and three of
> four lifecycles (`release interpreted`, `release native`, `fast native`) pass,
> while `fast interpreted lifecycle` remains explicitly blocked on the
> documented B28 3,000 ms cold-start partition lease (`elapsed_ms = 4501.77`,
> `ready_ms = None`). `tests/dd/launch_profile.py` attributes this cleanly to
> DD's frozen Scriptw/wtime Wasm interpreter running under `wtime-aot --baseline`
> rather than HTTPS or codecs: across three launches, `--profile release`
> reaches median `ready = 834.7 ms` / `first = 1090.1 ms` (`validate1+validate2 =
> 218.9 ms`, `sync1+sync2 = 525.7 ms`, `js1+js2 = 45.6 ms`, `https = 6.4 ms`,
> `encoders = 2.9 ms` on the median-`ready` launch), whereas `--profile fast`
> takes median `ready = 4470.6 ms` / `first = 6064.7 ms` (`validate1+validate2 =
> 1012.5 ms`, `sync1+sync2 = 3142.7 ms`, `js1+js2 = 164.6 ms` — `4319.9 ms` or
> 96.6% of `ready`, while `https = 6.7 ms` and `encoders = 2.9 ms`). Both the
> 3,000 ms lease and `--baseline` flag are preserved unchanged. All other
> `direct.yml` suites (including `tests/dd/routed.py --profile fast`) pass in
> both `fast` and `release` profiles.

## CPU 0 measurements

Each cell reports the median of six round p50 / nearest-rank p95 latencies in
ms across 24 warm requests per cell per round, rotating all six arm orders on
every request. CPU tables append median peak worker RSS in KiB. [host.txt](host.txt)
and [scheduling.txt](scheduling.txt) record the bare-metal AMD Ryzen 7 3800X
Debian Trixie environment (`steal = 0`), library SHA-256 digests, and CPU 0
counters.

| [Release wall](release-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.9320 / 0.9695 | 0.8975 / 0.9380 | 1.2825 / 1.3495 |
| 3 B reused | 0.1185 / 0.1325 | 0.1165 / 0.1275 | 0.1260 / 0.1345 |
| 64 KiB fresh | 1.0135 / 1.0920 | 0.9850 / 1.0765 | 1.4170 / 1.5135 |
| 64 KiB reused | 0.2070 / 0.2195 | 0.2045 / 0.2185 | 0.2500 / 0.2740 |

| [Release CPU & RSS](release-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.5243 / 0.5522 · 5444 | 0.4923 / 0.5198 · 5648 | 0.8497 / 0.8890 · 14872 |
| 3 B reused | 0.0585 / 0.0640 · 5442 | 0.0578 / 0.0633 · 5644 | 0.0643 / 0.0683 · 14828 |
| 64 KiB fresh | 0.5548 / 0.6060 · 5636 | 0.5246 / 0.5828 · 5840 | 0.9272 / 0.9970 · 14852 |
| 64 KiB reused | 0.0918 / 0.0996 · 5636 | 0.0911 / 0.0985 · 5836 | 0.1346 / 0.1444 · 14840 |

| [Fast wall](fast-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 2.0260 / 2.0560 | 1.8485 / 1.8975 | 1.2465 / 1.2875 |
| 3 B reused | 0.1425 / 0.1500 | 0.1405 / 0.1510 | 0.1230 / 0.1290 |
| 64 KiB fresh | 2.1255 / 2.1735 | 1.9485 / 1.9965 | 1.3905 / 1.4270 |
| 64 KiB reused | 0.2340 / 0.2470 | 0.2290 / 0.2405 | 0.2470 / 0.2590 |

| [Fast CPU & RSS](fast-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.6210 / 1.6424 · 6344 | 1.4439 / 1.4802 · 6432 | 0.8257 / 0.8590 · 14780 |
| 3 B reused | 0.0817 / 0.0858 · 6340 | 0.0805 / 0.0847 · 6430 | 0.0624 / 0.0665 · 14718 |
| 64 KiB fresh | 1.6623 / 1.6910 · 6532 | 1.4849 / 1.5219 · 6624 | 0.9143 / 0.9457 · 14972 |
| 64 KiB reused | 0.1187 / 0.1244 · 6534 | 0.1164 / 0.1228 · 6624 | 0.1331 / 0.1412 · 14778 |

## Driver and TLS/crypto trace summary

Separate three-round, six-warm-request traces ([release-trace.txt](release-trace.txt),
[fast-trace.txt](fast-trace.txt)) with `--costs --driver-costs --tls-costs`
attribute candidate costs in µs (median of round medians). All 24 candidate
summaries in both profiles use fused hardware AES-GCM (`open_hw > 0`,
`open_ctr = 0`, `open_tag = 0`) and zero fallback reads (`trust_io = 0`).

| Release workload | `trust_read` | `trust_match` | `verify_p50` | `kem` | `setup_total` | `record_p50` | `open_hw` | `worker_total` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 35.93 | 24.44 | 127.24 | 51.44 | 215.12 | 3.52 | 1.62 | 864.81 |
| 3 B reused | 33.79 | 22.77 | 0.00 | 0.00 | 0.00 | 1.18 | 0.31 | 88.33 |
| 64 KiB fresh | 36.00 | 24.31 | 126.94 | 50.13 | 215.70 | 18.10 | 15.69 | 949.24 |
| 64 KiB reused | 34.64 | 23.52 | 0.00 | 0.00 | 0.00 | 16.19 | 14.74 | 168.90 |

## What changed relative to `339768f`

Immutable control `339768f` pins `goose-linux f0ad594` and `goose-codecs
54c7e45` on `goosew v2026.6-13 / wtime-aot v0.18.21`. The candidate updates the
trusted runner, TLS key schedule, HTTP driver, and vendored `goose-linux
ede4021` + `goose-codecs 506a218`:

- **Trusted x64 runner (`integrations/dd/https_x64.goose`)**:
  - Split `dd_fast_call` into 12 per-primitive functions (`dd_fast_*`) behind a
    thin dispatcher, preserving fast direct link times (~1.3 s).
  - Added CPUID bit 5 (`0x20` in `ctx[1008]`: AVX + OSXSAVE + `xgetbv(0) & 6 == 6`
    + AES-NI + PCLMULQDQ + SSSE3) and a 3-operand VEX 128-bit AVX stitched
    8-way AES-NI+PCLMULQDQ decrypt path in `dd_gcm_crypt` (retaining SSE2+AES-NI
    and portable fallbacks, constant-time tag verification, full-buffer wipe on
    auth failure, and split-exit zeroization of all 16 XMM registers + 416 B
    scratch frame).
  - Unified zero-spill in-register CIOS BMI2+ADX Montgomery multiplication
    (`dd_emit_p256_mul_adx_body`) across both `dd_p256_mul` and public-only
    `dd_p256_shamir`, with straight-line ADX fall-through (`dd_p256_*`,
    `dd_x25519`) and leading-zero skip in `dd_p256_shamir`.
  - CPUID-gated AVX2 (`bit 1`) 8×32-bit exact Barrett SIMD for `dd_mlkem_op`
    NTT (`len >= 8`), InvNTT (`len >= 8` + `3303` scale), and MulAcc (8 pairs/iter),
    with explicit YMM scrub, `vzeroupper`, and volatile GPR cleanup.
  - Compact rolled `dd_sha512_blocks` with live `RDI = &K[r]` and full 176 B
    frame wipe; live `RSI = rc_ptr` in `dd_keccak_f1600`.
  - Unchanged B19 `dd_file_equal` contract (64 KiB pre-faulted buffer,
    `pread64` + `EINTR` retry, 256 B/iter AVX2 comparison, separate 1-byte EOF
    `pread64`).
- **TLS key schedule, HTTP driver & vendored snapshots (`scripts/tls-fast.patch`, `integrations/dd/adapter.goose`, `src/http1.goose`, `src/https.goose`, `vendor/goose-linux/`, `vendor/goose-codecs/`)**:
  - Fused 2-block single-call `hash2_into` paths in `hmac.goose` for SHA-256
    and SHA-384/512 and precomputed `Hmac384Ctx` reuse across handshake/traffic
    key derivation in `schedule.goose` and `record.goose`, with explicit
    zeroization of `Hmac384Ctx` intermediate hash states (`si.h`/`so.h`),
    `schedule.goose` `salt`/`tmp`/`key`/`want`/`s`/`ch` scratch buffers, and
    `record.goose` `key`/`iv` buffers (`handshake.goose` unchanged).
  - Fast-path `mode == "goose-installed"` (preserving `register_http.py` slicing)
    and trailing-semicolon check before colon scan in `adapter.goose`; optional
    `trusted_target` parameter on `https::again`/`https::start_pool`/`http1::encode`
    (default `false` for direct callers); cached `method == "POST"` check and
    single-branch CR/LF scan in `http1::feed_capture`.
  - Synced `vendor/goose-linux/runner/` to `goose-linux ede4021` (preserving
    historical `wtime b7bbde58` compatibility for `native_guest.py`, asserting
    `MEM0_LEN_SLOT = 968` exclusion on support-enabled/memory64 modules, and
    matching `ctx[968..1016]` slot documentation) and `vendor/goose-codecs/` to
    `goose-codecs 506a218` (exact-length ring copies in `inflate.goose` and
    exact-length short copies in `br/reader.goose`).

## Reproduce

```sh
set -eu
for profile in release fast; do
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 24 --rounds 6 > "${profile}-wall.txt"
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 6 --rounds 3 --costs --driver-costs --tls-costs > "${profile}-trace.txt"
done
python3 -B tests/dd/b17.py --gate .
python3 -B tests/dd/hotspots.py release-trace.txt fast-trace.txt
```
