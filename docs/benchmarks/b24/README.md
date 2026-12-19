# B24 isolated provider costs

The full [DD comparison](../b23/README.md) still favours libcurl.
These isolated measurements help decide where to spend engineering
time. They cannot score a workload, establish constant time, or qualify
a production provider.

## Public-input latency

Local Linux x86-64 on 2026-12-19, Xeon Platinum 8370C, CPU 2.
Each entry shows p50 / nearest-rank p95 in **microseconds**. Each
number is the median of six round statistics from 24 warm operations
per round. The [release](release.txt) and [fast](fast.txt) logs include
the preceding first operation, reported separately. Both sides first
reject invalid inputs, so the first operation is not cold startup.

| Build | Operation | Goose 0.9.1 | Goose 0.9.5 public | OpenSSL 3.5.7 via Python |
| --- | --- | ---: | ---: | ---: |
| Release | Verify one P-256 signature | 22,002.109 / 26,653.239 | 7,994.972 / 12,846.868 | 110.758 / 638.441 |
| Release | Open one AES-256-GCM record | 2,840.353 / 5,056.045 | Unavailable | 3.710 / 6.296 |
| Fast | Verify one P-256 signature | 23,585.230 / 32,856.666 | 8,255.276 / 11,970.192 | 102.298 / 987.184 |
| Fast | Open one AES-256-GCM record | 2,980.686 / 4,841.983 | Unavailable | 3.723 / 8.543 |

The repeat [release](repeat-release.txt) and [fast](repeat-fast.txt)
runs used identical per-profile executable hashes. Release verification
p50 was 19,566 µs on 0.9.1, 7,594 µs on the public candidate and 108 µs
on OpenSSL. Record opening was 2,603 µs versus 3.79 µs. The shared VM
showed substantial variability, especially at p95. No round or trial
was removed. Keep the two runs separate.

[The driver](../../../tests/dd/provider_cost.py) rotates all six
verification orders and alternates the two record orders. Both arms
time each operation in-process. Each Goose group uses a newly launched
[direct worker](../../../tests/dd/provider_cost.goose). The Python
driver uses Debian cryptography 43.0.0 linked to the same OpenSSL
version as the DD oracle. It includes Python binding and result allocation
costs. These are different call boundaries from native DD and TLS.
Do not add these medians or subtract them from request timings.

* Verification parses a fresh public point and DER signature on each
  call using RFC 6979 A.2.5 SHA-256 “sample” with a precomputed digest.
  Both Goose versions use the same strict 0.9.1 DER parser. The negative
  checks change the digest and truncate the signature. See the [full
  qualification](../../../SPEC.md#b20-public-p-256-verification) for more cases.
* The record uses the same fixed public inputs as the [B17 probe](../../../tests/dd/provider.goose).
  Initialize the provider outside the timer. Open 16,384 payload bytes
  and one content-type byte with a 12-byte nonce, the five-byte TLS-shaped
  header and full tag. Goose copies ciphertext into a private output buffer
  inside the timer. Verify every plaintext byte outside it. Reject changed
  ciphertext and tag independently and verify erasure of the mutable
  Goose output. Both the Debian binding and cryptography 50.0.0 with
  OpenSSL 4.0.1 agreed on the fixture digests.
* Public test data is encrypted once and opened repeatedly. The diagnostic
  never handles production secrets or changes TLS key lifetimes. The P-256 trial remains public-verification-only.

## Why software selection does not fix the direct build

The provider's own [software comparison switch](https://github.com/SorinS/bigmongoose/blob/5fa62c6577d1df4854e15cdd74c11fedf1a4b251/aes.goose#L401-L406)
can be set by the test caller. Its AES and [GCM initialization](https://github.com/SorinS/bigmongoose/blob/5fa62c6577d1df4854e15cdd74c11fedf1a4b251/gcm.goose#L238-L243)
still query CPU support before consulting that switch. All [six extra
builds](portable.txt) stopped at the unresolved `env.gslc_cpu_crypto`
import. The [previous 24 results](../b18-provider.txt) reproduced exactly.
No provider file, detection call or reported CPU feature was changed.

A usable software build needs an upstream portable entry point whose
reachable imports all exist on direct AOT. Hardware acceleration needs
the [reviewed feature and bulk interfaces](../../../SPEC.md#b16-fresh-handshake-guard-and-acceleration-boundary)
and all key, block, tail and authentication operations they reach.
Re-run the vector and negative tests, then all four DD workloads in both
profiles after any provider change. Link success or isolated speed cannot
replace that evidence or independent provider and native-runtime review.

## Reproduction

Use [primary tools](../../../README.md#run-the-tests) and the separate
[checksum-pinned supplemental pair](../../../SPEC.md#b18-compatibility-and-performance-checks).
The probe uses cryptography 50.0.0 on PATH. The cost driver checks
Debian python3-cryptography 43.0.0-3+deb13u1 and libssl3t64
3.5.7-1~deb13u3 via the binding versions. The direct workers use
goosew v2026.6-5 memory64, outlining, wtime-aot v0.15.0 x64 guard
pages, release -O2 or fast -O0 with baseline.

```sh
set -eu
for profile in release fast; do
  taskset -c 2 /usr/bin/python3 -uB tests/dd/provider_cost.py --profile "$profile" >"build/$profile-cost.log"
  /usr/bin/python3 -B tests/dd/provider_cost.py --report "build/$profile-cost.log"
done
/usr/bin/python3 -B tests/dd/provider_cost.py --report docs/benchmarks/b24/*release.txt docs/benchmarks/b24/*fast.txt
# Expected exit 77 with these pins. This capability remains blocked.
python3 -B tests/dd/provider.py --extra build/b18/tools --portable
```
