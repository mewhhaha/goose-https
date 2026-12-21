# B47 matched three-arm qualification (`goosew v2026.6-13 / wtime-aot v0.18.25`)

**Pure Goose (`goosew v2026.6-13 / wtime-aot v0.18.25`, synchronized with `goose-linux 9ff3f03` and `goose-codecs 506a218`) cleared `tests/dd/b17.py --gate` in all four workloads (`4/4`, `24/24` paired wins vs Debian `libcurl 8.14.1 / OpenSSL 3.5.10`) and passed all `8/8` combined DD isolation and lifecycle suites across both `fast` and `release` profiles.** Independent production security review in [SECURITY_REVIEW.md](../../../SECURITY_REVIEW.md) remains open; do not change production defaults.

## Three-arm wall-time results (CPU 0, 6 rounds × 24 warm requests per cell)

Control: immutable pre-`perf(b46)` baseline `339768f2c2cc0c6f14c572cc08bfa0b317b25b88` built with its own verified `wtime-aot v0.18.21` toolchain (`baseline.py`).
Stock: independent Debian `libcurl 8.14.1 / OpenSSL 3.5.10` (`ddad051df552f67316ff606f1d1a6e9e0c7d54c2e7fb99474df5d41c9112bffb`).

### Release profile (`-O2`, optimizing x64 AOT)

| Workload | Candidate p50 / p95 (ms) | Stock p50 / p95 (ms) | Release / Stock | Release / `339768f` | Paired wins vs stock | Peak RSS (KiB, Goose vs Stock) | Gate |
|---|---:|---:|---:|---:|---:|---:|---|
| `3 B fresh` | `0.8560 / 0.8695` | `1.2280 / 1.2560` | **0.697× / 0.692×** | `0.961× / 0.963×` | **6/6** | `5,384 vs 14,700` | **PASS** |
| `3 B reused` | `0.1110 / 0.1180` | `0.1200 / 0.1265` | **0.925× / 0.933×** | `0.991× / 0.992×` | **6/6** | `5,386 vs 14,910` | **PASS** |
| `64 KiB fresh` | `0.9445 / 0.9635` | `1.3690 / 1.3875` | **0.690× / 0.694×** | `0.962× / 0.968×` | **6/6** | `5,578 vs 14,842` | **PASS** |
| `64 KiB reused` | `0.1950 / 0.2035` | `0.2390 / 0.2500` | **0.816× / 0.814×** | `0.985× / 0.995×` | **6/6** | `5,578 vs 15,006` | **PASS** |

### Fast profile (`-O0`, `wtime-aot v0.18.25 --baseline`)

Single-pass virtual-stack `--baseline` (`wtime v0.18.23` + `v0.18.25` tail-call and incremental fixes) cuts `fast` warm p50 latency by **12.4%–55.2%** (**11.7%–55.2%** across p50/p95) vs `339768f`, drops per-cell median first-request cold startup from `98.4–98.7 ms` (`98.51 ms` overall median) to `16.0–16.2 ms` (`16.14 ms` overall median, `21.84 ms` round-1 cold; **6.1× faster**), cuts `fast` peak RSS by `1,114–1,116 KiB` (`5,224–5,418 KiB` vs `6,338–6,534 KiB`), and beats stock `libcurl` in **6/6 rounds across all four cells**:

| Workload | Fast p50 / p95 (ms) | Stock p50 / p95 (ms) | Fast / Stock | Fast / `339768f` | Paired wins vs stock | Peak RSS (KiB) | Guard (`< 1.05×`) |
|---|---:|---:|---:|---:|---:|---:|---|
| `3 B fresh` | `0.8970 / 0.9100` | `1.2255 / 1.2465` | `0.732× / 0.730×` | **0.448× / 0.450×** | **6/6** | `5,224` | **PASS** |
| `3 B reused` | `0.1140 / 0.1205` | `0.1200 / 0.1250` | `0.950× / 0.964×` | **0.829× / 0.837×** | **6/6** | `5,224` | **PASS** |
| `64 KiB fresh` | `0.9875 / 1.0045` | `1.3670 / 1.3940` | `0.722× / 0.721×` | **0.471× / 0.474×** | **6/6** | `5,418` | **PASS** |
| `64 KiB reused` | `0.1985 / 0.2085` | `0.2395 / 0.2515` | `0.829× / 0.829×` | **0.876× / 0.883×** | **6/6** | `5,418` | **PASS** |

Under `tests/dd/combined.py --vendored` on `wtime-aot v0.18.25`, all `4/4` `fast` and `4/4` `release` isolation and lifecycle suites pass on the unchanged `3,000 ms` B28 partition/expiry lease and `25,000 ms` withdrawal lease:

- **3,000 ms partition / expiry lease**: `fast interpreted` `ready_ms 940.32–961.85`, `first_reply_ms 1236.15–1257.86`; `fast native` `ready_ms 863.58–879.15`, `first_reply_ms 881.24–895.99`; `release interpreted` `ready_ms 798.57–832.81`, `first_reply_ms 1052.58–1088.69`; `release native` `ready_ms 724.47–748.00`, `first_reply_ms 741.89–764.80`.
- **25,000 ms withdrawal lease**: `fast interpreted` `ready_ms 924.20`, `first_reply_ms 1216.34`; `fast native` `ready_ms 870.25`, `first_reply_ms 886.79`; `release interpreted` `ready_ms 788.35`, `first_reply_ms 1045.60`; `release native` `ready_ms 721.87`, `first_reply_ms 738.54`.

## Separate head-to-head toolchain comparison (`v0.18.25` vs `6c5ffab` on `v0.18.21`)

In a separate matched CPU-0 three-arm run (`--compare-b47`) against the Astra-verified `v0.18.21` B46 shipping worker `6c5ffab` (**3/4** strict `b17.py --gate` pass, **4/4** `< 1.05×` adoption guard):

- **vs Stock (`libcurl`)**: release beat stock **6/6** in all four cells (`0.700×/0.697×` 3 B fresh, `0.929×/0.930×` 3 B reused, `0.691×/0.691×` 64 KiB fresh, `0.807×/0.804×` 64 KiB reused).
- **vs `6c5ffab` (`v0.18.21`)**: release passed `3/4` strict `<= 1.000×` cells and improved 7 of 8 percentiles (`0.996×–0.998×` p50 and `0.964×–0.998×` p95; `64 KiB reused` p50 `0.1960 vs 0.1955 ms`, `+0.5 µs` / `1.003×`, missed strict `<= 1.000×` while clearing the `< 1.05×` guard), cut release peak RSS by **260–262 KiB** (`5,384–5,580` vs `5,646–5,842 KiB`), and improved `fast` by **11.9%–50.8%** (`0.492×–0.881×` p50/p95, `6/6` vs `6c5ffab` in all four cells).

## Binary identities and host environment

[host.txt](host.txt) records the bare-metal AMD Ryzen 7 3800X host and Debian Trixie library digests (line 1 records parent commit `50883f8c67b972c419e1de8870c979d92217ec4a` prior to committing the `v0.18.25` toolchain and `goose-linux 9ff3f03` updates; all four candidate binaries reproduce byte-for-byte from the committed tree). Wall capture ran on quiet host CPU 0 (host loadavg `0.46` before, `0.95` after).

- Release wall candidate: `3d58d250062a6a4531c902b03087eb29f9ba335be2ebc517967f6477a329ea6d`
- Release trace candidate: `144c0b5983ed225c289e4c2209d81e77c63a3127a101e8089af945dc59939656`
- Fast wall candidate: `c1b80fd8b136b46b0bed671205d987863e5f7ac1bf67f8311c233a14faf74987`
- Fast trace candidate: `7774787715a95f1557c35895170c48f5011fd45f90d0255192e7d70d3e3ea665`
- Control (`339768f`, release wall / trace): `9228a7febb58543ec16261ace65a4601597b9517e8e41bd15956ac7b794e1190` / `1d096854cf25e693744e3ed7d3e840ad808e869288bc39f56ff3889f485263d9`
- Control (`339768f`, fast wall / trace): `b1ba11620f34f42b71229a81e07c9bed5876110764837f0e4b9296584b52cac8` / `bc147ac7927e914630736c77eb8a79ddeb1bd79e27993f52eba83861f4a89979`
- Stock (`transport` / `libcurl 8.14.1`): `ddad051df552f67316ff606f1d1a6e9e0c7d54c2e7fb99474df5d41c9112bffb`

## Reproduce

```sh
sh scripts/toolchain.sh
export PATH="$PWD/build/tools/goose-to-wasm-v2026.6-13-linux-x64/bin:$PWD/build/tools:$PATH"
mkdir -p build/b47
for profile in release fast; do
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 24 --rounds 6 > "build/b47/$profile-wall.txt"
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-b46 --count 6 --rounds 3 --costs --driver-costs --tls-costs > "build/b47/$profile-trace.txt"
done
python3 -B tests/dd/b17.py --gate build/b47
python3 -B tests/dd/hotspots.py build/b47/release-trace.txt build/b47/fast-trace.txt
python3 -B tests/dd/check_b17.py
```

All traces verify fused hardware AEAD (`open_hw > 0, open_ctr == 0, open_tag == 0`), full B19 CA file + EOF checks on every dispatch (`trust_io == 0, trust_match > 0`), and unchanged B20 public-verifier isolation.
