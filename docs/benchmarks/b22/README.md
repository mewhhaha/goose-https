# B22 supplemental direct toolchain

**Retain the primary compiler pair.** Neither supplemental build beat
DD/libcurl on a workload. Both failed the 5% regression guard in both
profiles. Tests used local Linux x64 on 2026-12-19.

This trial changes the candidate only. It uses goosew v2026.6-11
without outlining and wtime-aot v0.18.4 with matching support sources.
It keeps direct Wasm64, x64, guard pages, fast (-O0 and baseline) and
release (-O2). Its private TCP_NODELAY probe moved to slots 18/19
because the new runtime reserves 16 for resolution. The [patch](supplement.diff)
checks both tool digests and the affected socket ABI. The probe still
reads the setting back. All eight timed and instrumented worker binaries
had no dynamic section. No system TLS switch, C shim or simulated CPU
features were used. This combined trial cannot attribute a change to
either compiler or outlining alone.

* **0.9.1** keeps the original provider throughout. Fresh 64 KiB release
  p50 rose 6.21% and reused 64 KiB p95 rose 7.83%. Fast fresh 3 B p95
  rose 6.14%.
* **0.9.5 public** adds only the [B20 verifier](../b20/README.md).
  Release fresh 3 B improved 45% and fresh 64 KiB improved 38% at p50.
  Reused 3 B release p50 rose 14.77%. Reused 64 KiB fast p95 grew 18.82%.
  The public verifier did no work on the reused requests.

Both candidates still use 0.9.1 for AES-GCM. Separate release traces
put counter-mode AES at 9.65 and 9.61 ms for reused 64 KiB respectively.
The [bulk GCM and feature probes](../b18-provider.txt) still cannot link.
See [B16](../../../SPEC.md#b16-fresh-handshake-guard-and-acceleration-boundary)
for required native support and the independent review boundary.

## Matched timings

Each cell reports p50 / p95 in milliseconds, the median of the six round
statistics. The last column counts rounds where both fell versus the prior
worker. No candidate beat stock on both statistics in even one round.

| Trial | Build | POST response | TLS | Prior Goose | Candidate | DD libcurl | Both lower |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| 0.9.1 | Release | 3 B | Fresh | 57.9585 / 87.8585 | 59.8145 / 84.7225 | 5.2835 / 9.6755 | 0/6 |
| 0.9.1 | Release | 3 B | Reused | 0.7370 / 2.1755 | 0.6355 / 2.2065 | 0.2360 / 1.2880 | 1/6 |
| 0.9.1 | Release | 64 KiB | Fresh | 68.8170 / 130.3065 | 73.0935 / 96.5820 | 6.3710 / 10.9310 | 1/6 |
| 0.9.1 | Release | 64 KiB | Reused | 12.9700 / 18.5665 | 12.8890 / 20.0205 | 0.9025 / 2.5645 | 0/6 |
| 0.9.1 | Fast | 3 B | Fresh | 63.4495 / 84.8775 | 64.4710 / 90.0895 | 5.0185 / 8.3890 | 0/6 |
| 0.9.1 | Fast | 3 B | Reused | 0.5310 / 1.8845 | 0.4790 / 1.9620 | 0.1915 / 1.1650 | 1/6 |
| 0.9.1 | Fast | 64 KiB | Fresh | 76.9975 / 112.7585 | 77.5295 / 96.2250 | 6.0625 / 9.0425 | 1/6 |
| 0.9.1 | Fast | 64 KiB | Reused | 13.3710 / 20.2445 | 13.4990 / 18.8945 | 0.9190 / 2.9490 | 1/6 |
| 0.9.5 public | Release | 3 B | Fresh | 54.0870 / 67.5495 | 29.4990 / 40.5365 | 5.1840 / 8.3910 | 6/6 |
| 0.9.5 public | Release | 3 B | Reused | 0.5280 / 2.4350 | 0.6060 / 1.9010 | 0.2280 / 1.3825 | 2/6 |
| 0.9.5 public | Release | 64 KiB | Fresh | 66.4830 / 97.2365 | 40.9820 / 58.5090 | 5.9540 / 10.0430 | 5/6 |
| 0.9.5 public | Release | 64 KiB | Reused | 11.7810 / 14.9535 | 11.8990 / 15.2750 | 0.9655 / 2.4595 | 0/6 |
| 0.9.5 public | Fast | 3 B | Fresh | 65.0510 / 88.5695 | 32.2720 / 41.9160 | 5.1565 / 9.0545 | 6/6 |
| 0.9.5 public | Fast | 3 B | Reused | 0.4340 / 1.8665 | 0.4355 / 1.4705 | 0.2125 / 1.4190 | 2/6 |
| 0.9.5 public | Fast | 64 KiB | Fresh | 76.2845 / 98.0820 | 45.0730 / 57.9635 | 5.8340 / 9.4740 | 5/6 |
| 0.9.5 public | Fast | 64 KiB | Reused | 13.9075 / 19.5820 | 13.7485 / 23.2675 | 1.1195 / 3.2590 | 1/6 |

| Trial | Wall, first call, CPU, peak RSS | Separate stage traces |
| --- | --- | --- |
| 0.9.1 | [Release](b20/release-wall.txt) · [Fast](b20/fast-wall.txt) | [Release](b20/release-trace.txt) · [Fast](b20/fast-trace.txt) |
| 0.9.5 public | [Release](p256/release-wall.txt) · [Fast](p256/fast-wall.txt) | [Release](p256/release-trace.txt) · [Fast](p256/fast-trace.txt) |

Each trial rebuilds the digest-checked primary worker with goosew
v2026.6-5 and wtime-aot v0.15.0. The controls at 85f34d2 and be2e630
have identical worker hashes. The stock process builds the original
DD curl.c at ca6dff2 with GCC 14.2 -O2 and uses libcurl 8.14.1 with
OpenSSL 3.5.7. Every arm receives the same checked binary POST on one
loopback peer, HTTP/1.1 over TLS 1.3, P-256 authentication, X25519,
AES-256-GCM, the same Debian bundle plus fixture root, TCP_NODELAY
and no session resumption. Goose reads and checks every CA byte on
dispatch. Serial reuse is opt-in. Stock keeps its normal CA cache.

The [B17 design](../../../SPEC.md#b17-runtime-performance-target)
rotates all six orders for 24 warm requests per arm per round.
The first command includes initial trust load and is reported separately.
Fresh requires 25 connections and reused requires one, counting that
first call. Timing ends at checked binary completion and excludes DD
JSON, queues, DNS and JS. All clients, driver and peer shared CPU 3 on
a shared Xeon Platinum 8370C with four CPUs of quota. The [Linux ticks](scheduling.txt)
show 49.2–52.6% steal during whole wall commands including builds.
No adjustment or outlier removal was made. Compare within each row only.

## Reproduction

Use a disposable full checkout containing these logs. The candidate
source is 3d37a97 plus the archived patch. Follow [B19 setup](../b19/README.md#reproduction)
and install the [separate checksum-pinned tools](../../../SPEC.md#b18-compatibility-and-performance-checks)
in `build/b18/tools`. Keep the primary pair on PATH. The B18 provider
command is a separate capability test with expected blocked exit 77.

```sh
set -eu
patch -p1 --batch --forward --fuzz=0 <docs/benchmarks/b22/supplement.diff
python3 -B -c 'import sys; sys.path.insert(0,"tests"); from wtime.check import checkout; checkout()'
git -C build/deps/wtime fetch --depth=1 --no-tags https://github.com/mewhhaha/wtime.git fcbf0e5e9870585465c47ddda02c0326fea78d5c
for profile in release fast; do
  python3 -B tests/dd/verify_provider.py --profile "$profile"
  for gate in compare serial managed distro; do
    python3 -B "tests/dd/$gate.py" --public-verify --profile "$profile"
  done
done
for trial in p256 b20; do
  for profile in release fast; do
    prefix="build/$trial-$profile"
    grep '^cpu3 ' /proc/stat >"$prefix-schedule.txt"
    taskset -c 3 python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-"$trial" --count 6 --rounds 3 --costs >"$prefix-trace.txt"
    grep '^cpu3 ' /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/hotspots.py "$prefix-trace.txt"
    grep '^cpu3 ' /proc/stat >>"$prefix-schedule.txt"
    taskset -c 3 python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-"$trial" --count 24 --rounds 6 >"$prefix-wall.txt"
    grep '^cpu3 ' /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/b17.py "$prefix-wall.txt"
  done
done
```

The provider tests passed 580 arithmetic cases, 13 valid and 49 rejected
public verifications in standalone and DD builds of both profiles.
Run `python3 -B tests/dd/check_b17.py` to validate the archived decisions.
These results cannot establish production trust, provider safety or
composed DD compatibility.

Both profiles of the supplemental public-verifier candidate passed local
DD comparison, serial, managed and distro suites. These exercise negative
certificates and hostnames, cancellation, deadlines, trust changes,
revocation, queue retirement and preselected fallback without replay.
The TLS-only suite uses the primary compiler elsewhere. Do not count
it as a supplemental toolchain test.

The original-verifier build also passed both direct DD comparisons
locally. Repeat with `python3 -B tests/dd/compare.py --profile release`
and `--profile fast` in the same disposable checkout.
