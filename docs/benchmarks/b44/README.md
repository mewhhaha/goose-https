# B44 public verification through native DD JavaScript fetch

The [D32 entry point](../../../tests/dd/js_fetch.py) now accepts
`--public-verify` to qualify an alternative public P-256 verifier in the
staged DD fetch executable. It uses [the existing provider selector](../../../tests/dd/verify_provider.py)
after DD registration. Verify all source digests and the exact X.509
dispatch before making a selection. Reject existing `pv_*` Goose modules.
An invalid signature is terminal. There is no retry or change to
certificate policy. The admission writer, secret operations and WebCrypto
provider keep their existing configurations. No code in DD is published
or changed.

## Local results

On 2026-12-19, all six direct builds below produced the same
[seven checked outcomes](outcomes.txt). The [executable sizes and
SHA-256 hashes](checks.txt) cover direct memory64 modules and x64
native files. Each build ran the real staged DD JS bridge with a
disposable signed grant, loopback DNS and a P-256 test hierarchy.

| JS fetch build | Release | Fast |
| --- | --- | --- |
| Selected verifier 0.9.1 | Pass | Pass |
| B20 public verifier 0.9.5 | Pass | Pass |
| B43 public verifier 0.9.7 with private receive buffer | Pass | Pass |

The default module and executable matched the clean 72247d4 build
byte for byte in each profile. The public variants produced distinct
binaries. Both alternatives rejected a simultaneous request to run
a prebuilt `--registered` server before starting any executable.
B43 also passed the [routed A and AAAA, IPv6 transport](../../../tests/dd/routed.py)
and [typed EVP](../../../tests/dd/evp.py) checks in both profiles.
The routing test is a separate one-shot cleartext fixture. The EVP
test checks the existing WebCrypto provider.

The JS tests include a complete POST, informational response, gzip,
redirect policy, rejected DNS and certificates, queued and active
cancellation, deadlines, truncation, revocation and no replay.
D32 uses the signed managed policy. It never uses the B42 installed
CA file comparison. That comparison has its [own tests](../b42/README.md).
The [B43 worker timings](../b43/README.md) exclude JavaScript and
remain a failed performance gate. These functional checks do not cover
the production control plane, public DNS or the full registered DD
server. Both alternative verifiers require independent provider,
side-channel and native runtime review. Keep production on libcurl.

## Reproduce

Use the [primary direct tools](../../../README.md#run-the-tests) and
[DD prerequisites](../../../DD_ABI.md#d32-js-and-full-native-registration)
in a clean checkout containing this test. The recorded builds used the
test changes on 18e5f0e and the [B43 environment](../b43/host.txt).
Run with goosew v2026.6-5 direct memory64 and wtime-aot v0.15.0 x64
guard pages, -O2 for release and -O0 with baseline for fast.
`js-fetch-public-<profile>` is separate from the default executable.

```sh
set -eu
for profile in release fast
do
  python3 -B tests/dd/verify_provider.py --profile "$profile"
  python3 -B tests/dd/js_fetch.py --profile "$profile"
  python3 -B tests/dd/js_fetch.py --public-verify --profile "$profile"
done
```

For B43 use a **separate disposable checkout**. Set
`GOOSE_CRYPTO_097` to the [exact upstream revision](../b43/README.md#reproduce).
Apply the three patches only in that checkout. Do not mix binaries
between these runs.

```sh
set -eu
for patch_file in b38/provider.diff b33/receive.diff b42/trust.diff
do
  patch --batch --forward --no-backup-if-mismatch --fuzz=0 -p1 < "docs/benchmarks/$patch_file"
done
for profile in release fast
do
  python3 -B tests/dd/verify_provider.py --profile "$profile"
  python3 -B tests/dd/js_fetch.py --public-verify --profile "$profile"
  python3 -B tests/dd/routed.py --profile "$profile"
  python3 -B tests/dd/evp.py --profile "$profile"
done
```
