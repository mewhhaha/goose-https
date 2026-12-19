# B26 hybrid offer cost

**Stock wins every workload.** The faster hybrid key generator reduced
one part of ClientHello. It did not consistently improve the whole
request. The combined trial cut fresh release p50 by 52.15% and 43.04%
against the current Goose worker but increased reused 64 KiB p95 by
5.84%. The [B17 guard](../../../SPEC.md#b17-runtime-performance-target)
rejects both trials. Neither provider is promoted.

## Matched requests

Linux x64, Xeon Platinum 8370C, CPU 2 on 2026-12-19. Values show p50 /
nearest-rank p95 in milliseconds, each the median of six round statistics.
Per arm, cell and round, the driver measured 24 binary POSTs after one
separate first call with initial CA loading. All six arm orders rotate.
Fresh establishes 25 TLS connections. Opt-in serial reuse establishes one.
Wall logs include first-command latency, CPU, peak RSS and verified binary
identities. The timer spans worker command through checked completion.
It excludes startup, DNS, queues and JS.

All arms used TLS 1.3, X25519, AES-256-GCM, HTTP/1.1, the same P-256 chain,
149-root source, TCP_NODELAY and no session resumption. Goose offered
the same hybrid groups and generated fresh shares on every new connection.
The peer selected X25519 as in B17. **These measurements include the cost
of preparing a hybrid offer. They do not measure a negotiated hybrid
handshake.** Stock is DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae with
libcurl 8.14.1 and OpenSSL 3.5.7. Goose kept the per-request file check.
Both controls rebuild the identical selected worker. Compare within each
table only. The shared VM reported 47–51% CPU steal across these wall
runs in the [scheduler counters](scheduling.txt).

### New ML-KEM provider only

| Build | Body | Connection | Existing | Trial | Stock |
| --- | --- | --- | ---: | ---: | ---: |
| Release | 3 B | Fresh | 52.0510 / 80.5345 | 52.4030 / 71.7570 | 4.9820 / 10.2730 |
| Release | 3 B | Reused | 0.5150 / 1.9465 | 0.4805 / 2.0180 | 0.1980 / 0.7415 |
| Release | 64 KiB | Fresh | 68.3335 / 98.6495 | 64.7305 / 94.0390 | 6.3905 / 9.6050 |
| Release | 64 KiB | Reused | 12.3400 / 16.5060 | 11.7475 / 18.0195 | 0.7870 / 3.3415 |
| Fast | 3 B | Fresh | 61.7775 / 87.1035 | 58.1285 / 95.0165 | 4.6855 / 9.3055 |
| Fast | 3 B | Reused | 0.4580 / 1.9330 | 0.4660 / 2.0510 | 0.2240 / 1.3070 |
| Fast | 64 KiB | Fresh | 73.1590 / 108.1365 | 70.6895 / 103.9210 | 5.8065 / 11.2595 |
| Fast | 64 KiB | Reused | 13.0145 / 16.9215 | 12.8620 / 16.2715 | 0.7705 / 3.0965 |

[Release wall](b20/release-wall.txt) · [Fast wall](b20/fast-wall.txt) ·
[Release stages](b20/release-trace.txt) · [Fast stages](b20/fast-trace.txt)

The instrumented fresh 3 B release key-generation stage, including the
seed fill, fell from 1,536 to 639 µs. Its full ClientHello median moved
from 3,793 to 3,840 µs. This is too little to claim a material gain.
Release reused 64 KiB p95 rose 9.17%. Fast p95 rose 9.08% and 6.10%
for fresh and reused 3 B. Both profiles failed the guard.

### New ML-KEM with B20 public P-256 verification

| Build | Body | Connection | Existing | Trial | Stock |
| --- | --- | --- | ---: | ---: | ---: |
| Release | 3 B | Fresh | 50.2320 / 66.9515 | 24.0380 / 31.9500 | 4.9410 / 7.8235 |
| Release | 3 B | Reused | 0.4450 / 2.4315 | 0.4090 / 1.5440 | 0.1995 / 0.7060 |
| Release | 64 KiB | Fresh | 60.0265 / 81.6925 | 34.1920 / 50.8510 | 5.4970 / 8.8525 |
| Release | 64 KiB | Reused | 11.0795 / 14.3915 | 11.2920 / 15.2325 | 0.7295 / 2.4155 |
| Fast | 3 B | Fresh | 63.9865 / 93.7110 | 28.9695 / 47.7675 | 5.0870 / 10.1675 |
| Fast | 3 B | Reused | 0.4860 / 1.9535 | 0.4200 / 1.9815 | 0.1885 / 1.5870 |
| Fast | 64 KiB | Fresh | 79.2940 / 104.3175 | 41.1915 / 60.0665 | 6.1215 / 9.0380 |
| Fast | 64 KiB | Reused | 13.2125 / 17.2980 | 13.2120 / 17.9635 | 0.8150 / 2.5160 |

[Release wall](p256/release-wall.txt) · [Fast wall](p256/fast-wall.txt) ·
[Release stages](p256/release-trace.txt) · [Fast stages](p256/fast-trace.txt)

Fresh p50 and p95 both improved in six of six rounds against Goose for
each profile and size. Fast cleared the guard. On fresh 3 B in release,
the chain signature took 5.17 ms and CertificateVerify 5.78 ms versus
18.29 and 18.61 ms in the control. On reused 64 KiB, record opening
took 9.62 ms including 8.74 ms in counter mode. Each of these three
remaining provider stages by itself exceeded the matching stock p50.
These are separate three-round instrumented medians. Do not sum them
or subtract them from uninstrumented wall time.

## Provider qualification

The [disposable patch](trial.diff) selects the pinned
[bigmongoose 0.9.5](https://github.com/SorinS/bigmongoose/tree/5fa62c6577d1df4854e15cdd74c11fedf1a4b251)
ML-KEM module at two key-generation calls and the decapsulation call.
The adapter verifies the source closure, hash of the staged TLS file
and exact call counts. It isolates the imports and keeps the algorithms,
entropy source, fallback groups and authentication unchanged. The optional
[B20 verifier](../b20/README.md) handles public inputs only. The DD
X25519 timing was mixed so the TLS worker keeps the original X25519.

* [Provider checks](provider.txt) compare both implementations against
  RFC 7748 and an independent Python cryptography 50.0.0 / OpenSSL 4.0.1
  binding. The fixture checks the complete public key against a fixed
  seed for ML-KEM-768 and -1024, fresh encapsulations, decapsulation,
  short ciphertext rejection and an all-zero X25519 peer. It runs in
  standalone and DD builds. The 12 interleaved diagnostic samples per
  provider inform selection only.
* [TLS checks](interop.txt) gave the same results for each profile
  with each verifier. Python 3.12.14 / OpenSSL 3.5.8 independently
  reported the selected ServerHello group and key_share extension length
  for verified POSTs. Default negotiation selected X25519MLKEM768
  (4588, 1124 bytes). A second peer forced X25519 (29, 36 bytes).
  Bad issuer, signature, name, usage, time, records and cancellation
  remained covered.

These are functional tests on disposable inputs. Independent review of
the provider, generated code, timing behaviour, secret handling and
erasure is outstanding. No production trust or deployment claim follows.

## Reproduce

Use a disposable full checkout at this checkpoint, the [primary tools](../../../README.md#run-the-tests)
and [DD dependencies](../../../README.md#independent-dd-reference).
The original staged tree used 1fc715e55d42cd5862126b66a157b70365e2ff33
plus B25 serial coverage. Use goosew v2026.6-5 direct Wasm64 and
wtime-aot v0.15.0 x64 with guard pages. The patch changes only
test builders in that checkout. Do not install it as a default.

```sh
set -eu
python3 -B tests/dd/check_b17.py
patch --batch --forward --fuzz=0 -p1 <docs/benchmarks/b26/trial.diff
for profile in release fast; do
  taskset -c 2 python3 -B tests/dd/share_provider.py --profile "$profile"
  taskset -c 2 python3 -B tests/test.py --profile "$profile"
  taskset -c 2 python3 -B tests/test.py --profile "$profile" --public-verify
done
for arm in b20 p256; do
  for profile in release fast; do
    prefix="build/$arm-$profile"
    taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-"$arm" --count 6 --rounds 3 --costs >"$prefix-trace.txt"
    python3 -B tests/dd/hotspots.py "$prefix-trace.txt"
    taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-"$arm" --count 24 --rounds 6 >"$prefix-wall.txt"
    python3 -B tests/dd/b17.py "$prefix-wall.txt"
  done
done
```
