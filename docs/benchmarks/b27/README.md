# B27 direct provider import audit

Both direct host modes still block the upstream AES-GCM accelerator.
The [ordinary](default.txt) and [bundled](bundled.txt) runs on Linux x64
on 2026-12-19 had identical results except for the mode label. Each had
20 module inspections, six successful shipped known-answer tests and
24 blocked 0.9.5 links. Each command exited 77. No accelerated result
was scored. [B24](../b24/README.md) measured the selected record path
and [B26](../b26/README.md) measured full requests.

## Interface needed by the probe

The [reader](../../../tests/dd/provider_imports.py) checks the imported
function types on the generated Wasm before any attempted native link.
Every full 0.9.5 vector module reached these ten `env` declarations,
including when the caller set `aes_soft_only`. The shipped vector module
had zero `gslc_` imports. The entries below use Wasm memory64 types.
An address and an integer may both be i64. Use the pinned
[provider interface](https://github.com/SorinS/bigmongoose/blob/5fa62c6577d1df4854e15cdd74c11fedf1a4b251/cpu.goose)
for ownership and direction.

| Import | Arguments | Result |
| --- | --- | --- |
| `gslc_cpu_crypto` | none | i32 |
| `gslc_gcm_blocks` | eight i64 | i64 |
| `gslc_add_carry` | four i64 | i64 |
| `gslc_clmul` | three i64 | i64 |
| `gslc_aes_enc`, `gslc_aes_enc_last` | two i64 each | none |
| `gslc_aes_imc` | one i64 | none |
| `gslc_load_block`, `gslc_store_block`, `gslc_xor_block` | two i64 each | none |

The independent feature probe stopped at `gslc_cpu_crypto`. The
independent bulk probe stopped at `gslc_gcm_blocks`. Each probe imports
only its named provider function. The full module stops at the feature
query, so individual linker failures for the other eight entries are
unverified by B27. [B34](../b34/README.md) later checked each import
independently. The list describes these vector modules only.

A usable provider must expose a compatible upstream portable entry point
or support every reachable operation in a reviewed direct runtime.
Check actual CPU and OS support, memory bounds, mutability, alignment,
the bulk and tail results, error propagation and secret cleanup. A
matching function signature alone cannot establish compatibility. Do
not emulate availability, patch provider internals, link the C helper
or change TLS selection. Independent native-code and provider review
remain release requirements.

## Reproduce

Use the [primary setup](../../../README.md#run-the-tests) and
[checksum-pinned supplemental pair](../../../SPEC.md#b18-compatibility-and-performance-checks).
The primary pair is goosew v2026.6-5 and wtime-aot v0.15.0. The secondary
pair is v2026.6-11 and v0.18.4. The primary DD and standalone linkers
consume the same module. Both use direct Wasm64, x64, guard pages,
fast -O0 with baseline and release -O2. Each shipped provider test
compares full ciphertext and tag to an independent AESGCM oracle,
rejects altered data and checks output erasure.

Run each command separately. An unexpected function set, unrecognized
failure or failed vector is an error. Exit 77 means unavailable support.
The first command also works without `--extra` for primary-only evidence.

```sh
python3 -B tests/dd/provider.py --imports --portable --extra build/b18/tools
python3 -B tests/dd/provider.py --imports --portable --extra build/b18/tools --bundled-host
```
