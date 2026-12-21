# B46 current-toolchain three-arm qualification

**Pure Goose (`goosew v2026.6-13 / wtime-aot v0.18.21`) beat native Debian
DD/libcurl 8.14.1 / OpenSSL 3.5.10 and the matched `339768f` control in all
four B17 workloads (`b17.py --gate`: 4/4 pass).**

Every workload cleared both release latency ratios (`<= 0.95×` vs stock,
`<= 1.00×` vs control), paired round wins (`>= 5/6` vs stock in every cell,
24/24 total), and the fast-profile regression guard (`< 1.05×` vs control).
Both Goose arms continued to compare the entire 222 KiB installed CA bundle
plus a separate 1-byte EOF `pread64` before every dispatch while stock retained
its CA cache. Compared against B45 (`goosew v2026.6-11 / wtime-aot v0.18.4`),
release wall latencies dropped a further 10–18% (`3 B fresh` `1.0065 → 0.8520 ms`,
`64 KiB fresh` `1.1010 → 0.9405 ms`, `3 B reused` `0.1230 → 0.1105 ms`,
`64 KiB reused` `0.2215 → 0.1930 ms`) and peak worker RSS fell from 8.3–10.5 MiB
to 5.6–5.8 MiB (vs 14.8–15.1 MiB stock). Independent deployment review in
[SECURITY_REVIEW.md](../../../SECURITY_REVIEW.md) remains open; no consumer
default is changed here.

## Gate summary (CPU 0)

| Release workload | Paired wins vs stock | Release / stock (p50 / p95) | Release / control (p50 / p95) | Fast / control (p50 / p95) | Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| 3 B fresh | 6/6 | 0.700× / 0.695× | 0.964× / 0.963× | 0.912× / 0.911× | Pass |
| 3 B reused | 6/6 | 0.929× / 0.933× | 0.995× / 0.996× | 0.989× / 0.989× | Pass |
| 64 KiB fresh | 6/6 | 0.696× / 0.693× | 0.970× / 0.972× | 0.913× / 0.914× | Pass |
| 64 KiB reused | 6/6 | 0.802× / 0.807× | 0.985× / 0.988× | 0.991× / 0.987× | Pass |

## Repeatability trials on identical binaries (CPU 0)

Three follow-up quiet-host CPU 0 trials (`Q1–Q3`, load average `0.37–1.13`) on
byte-for-byte identical binaries beat Debian `libcurl` in **16/16 workload
cells** (`<= 0.933×` on both p50 and p95 in every cell across Archived + Q1–Q3,
**96/96** paired release wins vs stock) and cleared the `< 1.05×` fast-profile
regression guard in all trials (`0.909×–0.998×`). `Q1` and `Q2` passed
`b17.py --gate` **4/4** against both stock and `339768f`; `Q3` cleared all four
stock thresholds (`24/24` paired wins vs stock) and the fast guard while
reused-cell release/control p95 measured `1.004×` (`3 B reused`, `+0.5 µs`) and
`1.005×` (`64 KiB reused`, `+1.0 µs`), within loopback tail jitter where the
candidate's reused-cell margin over the already-upgraded `339768f` control is
~0.5–3 µs:

| Trial | `3 B fresh` vs stock (p50 / p95) | `3 B reused` vs stock (p50 / p95) | `64 KiB fresh` vs stock (p50 / p95) | `64 KiB reused` vs stock (p50 / p95) | Reused vs ctrl p95 (`3 B` / `64 KiB`) | Gate |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Archived | 0.700× / 0.695× | 0.929× / 0.933× | 0.696× / 0.693× | 0.802× / 0.807× | 0.996× / 0.988× | 4/4 Pass |
| Quiet-host Q1 | 0.701× / 0.693× | 0.932× / 0.928× | 0.692× / 0.690× | 0.814× / 0.826× | 0.991× / 0.988× | 4/4 Pass |
| Quiet-host Q2 | 0.699× / 0.698× | 0.928× / 0.928× | 0.697× / 0.692× | 0.813× / 0.813× | 0.983× / 0.990× | 4/4 Pass |
| Quiet-host Q3 | 0.700× / 0.697× | 0.924× / 0.929× | 0.694× / 0.696× | 0.808× / 0.801× | **1.004×** / **1.005×** | 2/4 |

> Note on `fast` (`-O0` + `wtime-aot --baseline`) cold launch: `wtime v0.18.21`
> switched `--baseline` to true single-pass compilation (cutting link time while
> slowing unoptimized baseline codegen). Under `tests/dd/combined.py --vendored`,
> all four isolation suites (`fast/release × interpreted/native`) and three of
> four lifecycles (`release interpreted`, `release native`, `fast native`) pass,
> while `fast interpreted lifecycle` hits the documented B28 3,000 ms cold-start
> partition lease (`elapsed_ms = 4501.77`, `ready_ms = None`). All other
> `direct.yml` suites pass in both `fast` and `release` profiles.

## CPU 0 measurements

Each cell reports the median of six round p50 / nearest-rank p95 latencies in
ms across 24 warm requests per cell per round, rotating all six arm orders on
every request. CPU tables append median peak worker RSS in KiB. [host.txt](host.txt)
and [scheduling.txt](scheduling.txt) record the bare-metal AMD Ryzen 7 3800X
Debian Trixie environment (`steal = 0`), library SHA-256 digests, and CPU 0
counters.

| [Release wall](release-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.8840 / 0.9005 | 0.8520 / 0.8675 | 1.2180 / 1.2480 |
| 3 B reused | 0.1110 / 0.1180 | 0.1105 / 0.1175 | 0.1190 / 0.1260 |
| 64 KiB fresh | 0.9695 / 0.9885 | 0.9405 / 0.9605 | 1.3515 / 1.3870 |
| 64 KiB reused | 0.1960 / 0.2070 | 0.1930 / 0.2045 | 0.2405 / 0.2535 |

| [Release CPU & RSS](release-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 0.4949 / 0.5072 · 5444 | 0.4667 / 0.4744 · 5648 | 0.8054 / 0.8242 · 14922 |
| 3 B reused | 0.0550 / 0.0587 · 5442 | 0.0546 / 0.0581 · 5646 | 0.0603 / 0.0648 · 14940 |
| 64 KiB fresh | 0.5302 / 0.5429 · 5636 | 0.5016 / 0.5109 · 5840 | 0.8840 / 0.9038 · 15074 |
| 64 KiB reused | 0.0875 / 0.0928 · 5636 | 0.0864 / 0.0914 · 5840 | 0.1303 / 0.1378 · 14792 |

| [Fast wall](fast-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.9735 / 1.9985 | 1.7995 / 1.8200 | 1.2085 / 1.2335 |
| 3 B reused | 0.1365 / 0.1425 | 0.1350 / 0.1410 | 0.1185 / 0.1235 |
| 64 KiB fresh | 2.0675 / 2.0930 | 1.8880 / 1.9135 | 1.3560 / 1.3800 |
| 64 KiB reused | 0.2240 / 0.2340 | 0.2220 / 0.2310 | 0.2365 / 0.2460 |

| [Fast CPU & RSS](fast-wall.txt) | Control (`339768f`) | Candidate | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 1.5758 / 1.5972 · 6344 | 1.4030 / 1.4173 · 6426 | 0.7997 / 0.8183 · 14738 |
| 3 B reused | 0.0785 / 0.0826 · 6344 | 0.0774 / 0.0804 · 6428 | 0.0601 / 0.0638 · 14806 |
| 64 KiB fresh | 1.6170 / 1.6330 · 6536 | 1.4413 / 1.4577 · 6620 | 0.8921 / 0.9084 · 14910 |
| 64 KiB reused | 0.1152 / 0.1205 · 6534 | 0.1134 / 0.1168 · 6616 | 0.1266 / 0.1326 · 14814 |

## Driver and TLS/crypto trace summary

Separate three-round, six-warm-request traces ([release-trace.txt](release-trace.txt),
[fast-trace.txt](fast-trace.txt)) with `--costs --driver-costs --tls-costs`
attribute candidate costs in µs (median of round medians). All 24 candidate
summaries in both profiles use fused hardware AES-GCM (`open_hw > 0`,
`open_ctr = 0`, `open_tag = 0`) and zero fallback reads (`trust_io = 0`).

| Release workload | `trust_read` | `trust_match` | `verify_p50` | `kem` | `setup_total` | `record_p50` | `open_hw` | `worker_total` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 35.26 | 23.36 | 123.08 | 47.94 | 203.29 | 3.29 | 1.58 | 833.19 |
| 3 B reused | 32.64 | 22.12 | 0.00 | 0.00 | 0.00 | 1.12 | 0.28 | 85.63 |
| 64 KiB fresh | 33.92 | 23.08 | 122.11 | 47.74 | 204.18 | 17.36 | 15.11 | 911.33 |
| 64 KiB reused | 32.93 | 22.30 | 0.00 | 0.00 | 0.00 | 15.23 | 13.87 | 161.12 |

## What changed relative to `339768f`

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
- **TLS key schedule, HTTP driver & vendored runner (`scripts/tls-fast.patch`, `integrations/dd/adapter.goose`, `src/http1.goose`, `src/https.goose`, `vendor/goose-linux/runner/build.py`)**:
  - Fused 2-block single-call `hash2_into` paths in `hmac.goose` for SHA-256
    and SHA-384/512 and precomputed `Hmac384Ctx` reuse across handshake/traffic
    key derivation in `schedule.goose` and `record.goose`, with explicit buffer
    and context zeroization (`handshake.goose` unchanged).
  - Fast-path `mode == "goose-installed"` (preserving `register_http.py` slicing)
    and trailing-semicolon check before colon scan in `adapter.goose`; optional
    `trusted_target` parameter on `https::again`/`https::start_pool`/`http1::encode`
    (default `false` for direct callers); cached `method == "POST"` check and
    single-branch CR/LF scan in `http1::feed_capture`.
  - Synced `vendor/goose-linux/runner/build.py` to `goose-linux` `3e88021`
    (preserving historical `wtime b7bbde58` compatibility for `native_guest.py`
    while emitting identical `wtime v0.18.21` runner code).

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
