# B23 paired verification and setup trial

**Stock was fastest in all four workloads on both CPUs.** Combining
the [B20 public verifier](../b20/README.md) with the [B21 setup change](../b21/README.md)
cut release p50 by 51% for fresh 3 B, 41% for fresh 64 KiB and 20–23% for
reused 3 B. The 64 KiB reuse median moved in opposite directions on
the two CPUs. The release guard passed twice. Fast failed twice. Keep
the original worker and primary tools. The public verifier remains an
explicit test option and requires independent review.

## Matched timings

Each cell reports p50 / p95 in milliseconds, the median of the six round
statistics. The last column counts rounds where both fell versus the prior
worker. No candidate beat stock on both statistics in even one round.

| Trial | Build | POST response | TLS | Prior Goose | Candidate | DD libcurl | Both lower |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| CPU 0 | Release | 3 B | Fresh | 50.1825 / 62.7195 | 24.7725 / 32.1040 | 4.4980 / 7.2890 | 5/6 |
| CPU 0 | Release | 3 B | Reused | 0.4640 / 2.1945 | 0.3730 / 1.9540 | 0.1910 / 0.8670 | 4/6 |
| CPU 0 | Release | 64 KiB | Fresh | 60.4200 / 94.5905 | 35.6985 / 46.1000 | 5.2535 / 8.8720 | 6/6 |
| CPU 0 | Release | 64 KiB | Reused | 11.3615 / 16.3535 | 11.6140 / 16.0570 | 0.8395 / 2.8390 | 2/6 |
| CPU 0 | Fast | 3 B | Fresh | 55.0290 / 75.5545 | 26.0455 / 32.7810 | 4.3065 / 7.5940 | 6/6 |
| CPU 0 | Fast | 3 B | Reused | 0.3530 / 2.0770 | 0.3470 / 2.3885 | 0.1930 / 1.3335 | 1/6 |
| CPU 0 | Fast | 64 KiB | Fresh | 65.4230 / 78.5260 | 36.6725 / 46.6155 | 4.8925 / 7.7625 | 6/6 |
| CPU 0 | Fast | 64 KiB | Reused | 11.6110 / 14.6460 | 11.5390 / 13.3830 | 0.5650 / 2.8295 | 4/6 |
| CPU 3 | Release | 3 B | Fresh | 54.5325 / 73.8875 | 26.6780 / 38.0860 | 5.0830 / 8.8805 | 6/6 |
| CPU 3 | Release | 3 B | Reused | 0.6295 / 2.0225 | 0.4820 / 1.5960 | 0.2045 / 1.6810 | 3/6 |
| CPU 3 | Release | 64 KiB | Fresh | 65.1385 / 99.8575 | 38.5430 / 53.1735 | 5.9540 / 9.2695 | 6/6 |
| CPU 3 | Release | 64 KiB | Reused | 12.0815 / 15.6410 | 11.7580 / 14.9775 | 0.8700 / 2.2880 | 3/6 |
| CPU 3 | Fast | 3 B | Fresh | 66.8465 / 105.8995 | 31.1900 / 54.3775 | 5.4435 / 8.9665 | 6/6 |
| CPU 3 | Fast | 3 B | Reused | 0.5045 / 1.8015 | 0.6090 / 1.8575 | 0.2210 / 1.5970 | 1/6 |
| CPU 3 | Fast | 64 KiB | Fresh | 80.0480 / 125.1185 | 44.1680 / 58.2720 | 6.6280 / 11.5635 | 6/6 |
| CPU 3 | Fast | 64 KiB | Reused | 14.0575 / 19.5180 | 14.1265 / 20.7605 | 0.8945 / 2.4785 | 1/6 |

| Trial | Wall, first call, CPU, peak RSS | Separate stage traces |
| --- | --- | --- |
| CPU 0 | [Release](cpu0/release-wall.txt) · [Fast](cpu0/fast-wall.txt) | [Release](cpu0/release-trace.txt) · [Fast](cpu0/fast-trace.txt) |
| CPU 3 | [Release](cpu3/release-wall.txt) · [Fast](cpu3/fast-wall.txt) | [Release](cpu3/release-trace.txt) · [Fast](cpu3/fast-trace.txt) |

Fast 3 B reused p95 rose 15.0% on CPU 0. Fast 3 B reused p50 rose
20.71% and 64 KiB reused p95 rose 6.37% on CPU 3. No failed guard or
slow round was dropped. Measurements ran sequentially on 2026-12-19 on a
shared Linux x64 Xeon Platinum 8370C with four CPUs of quota. The [Linux
scheduling samples](scheduling.txt) cover each command including compilation.
Steal during wall runs was 45.3% and 42.5% on CPU 0 and 51.5% and 51.7%
on CPU 3, release and fast respectively. These samples do not establish
why the tails changed. Compare within a row only.

## Where the time went

Independent instrumented runs, median of three round medians in µs.
Each round used six timed requests per arm and a separate first call.
The following times are for the candidate in release. They overlap
and must not be added or deducted from uninstrumented latencies.

| Workload | Stage | CPU 0 | CPU 3 |
| --- | --- | ---: | ---: |
| Fresh 3 B | ClientHello including key shares | 3,739 | 4,539 |
| Fresh 3 B | Shared secret | 881 | 1,402 |
| Fresh 3 B | CA signature | 4,468 | 5,981 |
| Fresh 3 B | CertificateVerify | 5,035 | 6,078 |
| Reused 3 B | Trust source check | 145 | 177 |
| Reused 3 B | Socket buffer setup | 2.73 | 3.05 |
| Reused 64 KiB | TLS record opening | 9,824 | 11,095 |
| Reused 64 KiB | AES counter operation inside record opening | 8,414 | 10,248 |
| Reused 64 KiB | HTTP framing | 6.78 | 6.51 |

Each fresh exchange required one CA signature and one CertificateVerify.
Each reused call retained the full source check, bounded lease and
record authentication. The large reply used five records. Even a single
public verification cost roughly the whole small fresh stock request in
the separate traces. Record opening dominated the large reused case.
The [link probe](../b18-provider.txt) rules out enabling the upstream
accelerated AES-GCM code with the tested direct tools. Framing changes
alone cannot plausibly bridge this gap.

## Reproduction

Use a disposable full checkout containing these logs. The candidate
source is 3d37a97 with the archived B21 setup patch and the explicit
B20 verifier. Follow [B19 dependency setup](../b19/README.md#reproduction).
Both Goose workers use goosew v2026.6-5 direct memory64 with outlining
and wtime-aot v0.15.0 x64 with guard pages. The [B17 contract](../../../SPEC.md#b17-runtime-performance-target)
and [stock versions and workload](../b22/README.md#matched-timings)
are unchanged. Each CPU ran its own complete experiment. Reuse is opt-in.

```sh
set -eu
patch -p1 --batch --forward --fuzz=0 <docs/benchmarks/b21/setup.diff
for profile in release fast; do
  for gate in test dd/compare dd/serial dd/managed dd/distro; do
    python3 -B "tests/$gate.py" --public-verify --profile "$profile"
  done
done
for cpu in 0 3; do
  for profile in release fast; do
    prefix="build/cpu$cpu-$profile"
    grep "^cpu$cpu " /proc/stat >"$prefix-schedule.txt"
    taskset -c "$cpu" python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-p256 --count 6 --rounds 3 --costs >"$prefix-trace.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/hotspots.py "$prefix-trace.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    taskset -c "$cpu" python3 -uB tests/dd/persistent.py --published --profile "$profile" --compare-p256 --count 24 --rounds 6 >"$prefix-wall.txt"
    grep "^cpu$cpu " /proc/stat >>"$prefix-schedule.txt"
    python3 -B tests/dd/b17.py "$prefix-wall.txt"
  done
done
```

Check the logged wall and trace identities, connection and body counts,
trust and verification counters, timing decisions and CPU samples with
`python3 -B tests/dd/check_b17.py`. This trial changes no default.

All ten local conformance commands above passed. The cases include
invalid certificates and names, record rejection, coding and framing
bounds, streaming, cancellation, trust changes, signed publication,
lease retirement, fallback selection and no replay. These are worker
and protocol checks. The complete staged application and production
security review are separate requirements.
