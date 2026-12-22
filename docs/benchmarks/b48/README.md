# B48 matched three-arm qualification (`goosew v2026.6-13 / wtime-aot v0.18.33`)

**Pure Goose (`goosew v2026.6-13 / wtime-aot v0.18.33`, synchronized with `goose-linux 0fdc181f` and `goose-codecs 5f10c7a`) cleared `tests/dd/b17.py --gate` in all four workloads (`4/4`, `24/24` paired wins vs Debian `libcurl 8.14.1 / OpenSSL 3.5.10`) across three consecutive quiet-host repeatability trials (`3/3` full `4/4` passes, `71/72` paired wins vs stock) and passed all `8/8` combined DD isolation and lifecycle suites across both `fast` and `release` profiles on Debian Trixie CI (`50962842490`).** Independent production security review in [SECURITY_REVIEW.md](../../../SECURITY_REVIEW.md) remains open; do not change production defaults.

## Three-arm wall-time results (CPU 0, 6 rounds × 24 warm requests per cell)

Control: immutable pre-`perf(b46)` baseline `339768f2c2cc0c6f14c572cc08bfa0b317b25b88` built with its own verified `wtime-aot v0.18.21` toolchain (`baseline.py`).
Stock: independent Debian `libcurl 8.14.1 / OpenSSL 3.5.10` (`ddad051df552f67316ff606f1d1a6e9e0c7d54c2e7fb99474df5d41c9112bffb`).

### Release profile (`-O2`, optimizing x64 AOT)

| Workload | Candidate p50 / p95 (ms) | Stock p50 / p95 (ms) | Release / Stock | Release / `339768f` | Paired wins vs stock | Median Peak RSS (KiB, Goose vs Stock) | Gate |
|---|---:|---:|---:|---:|---:|---:|---|
| `3 B fresh` | `0.8625 / 0.8855` | `1.2315 / 1.2630` | **0.700× / 0.701×** | `0.963× / 0.960×` | **6/6** | `5,136 vs 14,762` | **PASS** |
| `3 B reused` | `0.1110 / 0.1200` | `0.1195 / 0.1280` | **0.929× / 0.938×** | `0.987× / 0.984×` | **6/6** | `5,134 vs 14,650` | **PASS** |
| `64 KiB fresh` | `0.9495 / 0.9705` | `1.3710 / 1.4110` | **0.693× / 0.688×** | `0.963× / 0.959×` | **6/6** | `5,328 vs 14,798` | **PASS** |
| `64 KiB reused` | `0.1975 / 0.2080` | `0.2445 / 0.2570` | **0.808× / 0.809×** | `0.988× / 0.983×` | **6/6** | `5,328 vs 14,742` | **PASS** |

Peak release worker RSS across rounds (`5,134–5,328 KiB` median, `5,140–5,328 KiB` max; `5.01–5.20 MiB`) cuts another `250 KiB` below `B47` (`5,384–5,578 KiB`) and remains ~`2.8×` smaller than stock `libcurl` (`14,650–14,798 KiB` median, `14,932–15,040 KiB` max; `14.31–14.45 MiB`).

### Fast profile (`-O0`, `wtime-aot v0.18.33 --baseline`)

Single-pass virtual-stack `--baseline` cuts `fast` warm p50 latency by **12.9%–55.2%** (**13.1%–54.8%** p95) vs `339768f`, drops per-cell median first-request cold startup from `99.24–101.05 ms` (`99.40 ms` overall median) to `14.93–15.28 ms` (`15.08 ms` overall median, `21.01 ms` round-1 cold; **6.6× faster**), and cuts `fast` median peak RSS by `1,220–1,222 KiB` (`5,120–5,314 KiB` vs `6,340–6,534 KiB`):

| Workload | Fast p50 / p95 (ms) | Stock p50 / p95 (ms) | Fast / Stock | Fast / `339768f` | Paired wins vs stock | Median Peak RSS (KiB) | Guard (`< 1.05×`) |
|---|---:|---:|---:|---:|---:|---:|---|
| `3 B fresh` | `0.9075 / 0.9275` | `1.2440 / 1.2765` | `0.730× / 0.727×` | **0.448× / 0.452×** | **6/6** | `5,122` | **PASS** |
| `3 B reused` | `0.1160 / 0.1260` | `0.1215 / 0.1275` | `0.955× / 0.988×` | **0.832× / 0.834×** | `4/6` | `5,120` | **PASS** |
| `64 KiB fresh` | `1.0025 / 1.0340` | `1.3885 / 1.4185` | `0.722× / 0.729×` | **0.474× / 0.478×** | **6/6** | `5,314` | **PASS** |
| `64 KiB reused` | `0.2020 / 0.2155` | `0.2445 / 0.2615` | `0.826× / 0.824×` | **0.871× / 0.869×** | **6/6** | `5,312` | **PASS** |

## Repeatability and contention disclosure

Three consecutive quiet-host CPU-0 trials (`r1`–`r3`, host 1m loadavg `0.85 → 1.01` with zero competing builds; `r2` archived above) produced bit-identical candidate binaries and cleared **4/4** `b17.py --gate` in all three trials (`12/12` workload cells):

| Trial | Host 1m load (`before → after`) | `3 B fresh` | `3 B reused` | `64 KiB fresh` | `64 KiB reused` | Gate |
|---|---|---:|---:|---:|---:|---|
| `r1` | `0.85 → 1.04` | `5/6`, `0.696/0.702×` (ctrl `0.964/0.965×`) | `6/6`, `0.933/0.908×` (ctrl `0.991/0.988×`) | `6/6`, `0.690/0.693×` (ctrl `0.963/0.961×`) | `6/6`, `0.807/0.828×` (ctrl `0.987/0.998×`) | **4/4 PASS** |
| `r2` (archived) | `1.04 → 1.02` | `6/6`, `0.700/0.701×` (ctrl `0.963/0.960×`) | `6/6`, `0.929/0.938×` (ctrl `0.987/0.984×`) | `6/6`, `0.693/0.688×` (ctrl `0.963/0.959×`) | `6/6`, `0.808/0.809×` (ctrl `0.988/0.983×`) | **4/4 PASS** |
| `r3` | `1.02 → 1.01` | `6/6`, `0.697/0.704×` (ctrl `0.964/0.972×`) | `6/6`, `0.933/0.930×` (ctrl `0.996/0.992×`) | `6/6`, `0.690/0.689×` (ctrl `0.964/0.955×`) | `6/6`, `0.803/0.822×` (ctrl `0.985/0.990×`) | **4/4 PASS** |

In an earlier non-quiet exploratory series where 7× `clang-23` background builds ramped host load from `0.25 → 4.06`, `b48-quiet` (`3/4`, `3 B reused` `4/6` / ctrl p95 `1.017×`), `b48-q1` (`4/4`, load `1.21 → 1.71`), `b48-q2` (`3/4`, load `1.71 → 2.89`, `3 B reused` ctrl p95 `1.004×`), and `b48-q3` (`1/4`, load `2.89 → 4.06`, p95 spikes `1.013–1.066×` while all four p50 medians still beat stock and control) confirmed that background CPU saturation causes tail jitter on 110 µs reused calls.

Under `tests/dd/combined.py --vendored` in Debian Trixie CI run `50962842490` on `wtime-aot v0.18.33`, all `4/4` `fast` and `4/4` `release` isolation and lifecycle suites passed on the unchanged `3,000 ms` B28 partition/expiry lease and `25,000 ms` withdrawal lease:

- **3,000 ms partition / expiry lease**: `release interpreted` `ready_ms 599.85–607.73`, `first_reply_ms 797.99–804.72`; `release native` `ready_ms 626.77–634.37`, `first_reply_ms 638.56–646.01`; `fast interpreted` `ready_ms 589.88–590.64`, `first_reply_ms 785.83–786.35`; `fast native` `ready_ms 655.60–662.16`, `first_reply_ms 666.11–672.54`.
- **25,000 ms withdrawal lease**: `release interpreted` `ready_ms 607.22`, `first_reply_ms 806.57`; `release native` `ready_ms 625.50`, `first_reply_ms 637.05`; `fast interpreted` `ready_ms 585.83`, `first_reply_ms 782.68`; `fast native` `ready_ms 659.79`, `first_reply_ms 670.28`.

## Separate head-to-head toolchain comparison (`v0.18.33` vs `6c5ffab` on `v0.18.21`)

In a matched quiet-host CPU-0 three-arm run (`--compare-b47`, load `1.01 → 1.21`) against the verified `v0.18.21` B46 shipping worker `6c5ffab` (**3/4** strict `b17.py --gate` pass, **4/4** `< 1.05×` adoption guard):

- **vs Stock (`libcurl`)**: release beat stock **6/6** in all four cells (`0.696×/0.707×` 3 B fresh, `0.933×/0.910×` 3 B reused, `0.692×/0.693×` 64 KiB fresh, `0.811×/0.812×` 64 KiB reused).
- **vs `6c5ffab` (`v0.18.21`)**: release passed `3/4` strict `<= 1.000×` cells and improved or matched 7 of 8 percentiles (`0.993×–1.000×` p50 and `0.977×–0.996×` p95; `3 B fresh` p95 `0.9125 vs 0.9085 ms` / `1.004×`, clearing the `< 1.05×` guard), cut release median peak RSS by **512–516 KiB** (`5,132–5,328` vs `5,648–5,840 KiB`), and improved `fast` by **11.9%–50.8%** (`0.492×–0.881×` p50, `0.494×–0.878×` p95, `6/6` vs `6c5ffab` in all four cells). An earlier `--compare-b47` run also passed **4/4** strict (`0.991×–0.997×` p50, `0.913×–0.999×` p95).

## Binary identities and host environment

[host.txt](host.txt) records the bare-metal AMD Ryzen 7 3800X host and Debian Trixie library digests at commit `034a6b1e4dd840a8210d8213eb2529e5fbef7c19` (prior to adding `docs/benchmarks/b48/` and updating `BENCHMARKS.md` / `tests/dd/check_b17.py`; all four candidate binaries reproduce byte-for-byte from the committed tree).

- Release wall candidate: `96e85f64d3ce60e78382f42f25428ce552293cb203a3799db4e14b92b272303e`
- Release trace candidate: `a11ea751b6ca0607db0af31640f4cbb195812cc7abdbf3c58f5348a5665c0288`
- Fast wall candidate: `660575fcf3d17974e89c3f02711c8eda8da41279edf638a18ab5730efa0945e1`
- Fast trace candidate: `f9ee68a70f168803f111f91843c757349beafd79ae80e727191fce30007edd8b`
- Control (`339768f`, release wall / trace): `9228a7febb58543ec16261ace65a4601597b9517e8e41bd15956ac7b794e1190` / `1d096854cf25e693744e3ed7d3e840ad808e869288bc39f56ff3889f485263d9`
- Control (`339768f`, fast wall / trace): `b1ba11620f34f42b71229a81e07c9bed5876110764837f0e4b9296584b52cac8` / `bc147ac7927e914630736c77eb8a79ddeb1bd79e27993f52eba83861f4a89979`
- Stock (`transport` / `libcurl 8.14.1`): `ddad051df552f67316ff606f1d1a6e9e0c7d54c2e7fb99474df5d41c9112bffb`

## Reproduce

```sh
sh scripts/toolchain.sh
export PATH="$PWD/build/tools/goose-to-wasm-v2026.6-13-linux-x64/bin:$PWD/build/tools:$PATH"
mkdir -p build/b48
for profile in release fast; do
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 24 --rounds 6 > "build/b48/$profile-wall.txt"
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 6 --rounds 3 --costs --driver-costs --tls-costs > "build/b48/$profile-trace.txt"
done
python3 -B tests/dd/b17.py --gate build/b48
python3 -B tests/dd/hotspots.py build/b48/release-trace.txt build/b48/fast-trace.txt
python3 -B tests/dd/check_b17.py
```

All traces verify fused hardware AEAD (`open_hw > 0, open_ctr == 0, open_tag == 0`), full B19 CA file + EOF checks on every dispatch (`trust_io == 0, trust_match > 0`), and unchanged B20 public-verifier isolation.
