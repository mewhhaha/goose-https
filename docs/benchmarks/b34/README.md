# B34 direct linker requirements for AES-GCM

**Each of the ten imports is independently unavailable.** A capability
query was the first error on the full module. Resolving that query alone
would still leave nine unsupported imports on these pins. This blocks
the accelerated record path. The default transport, TLS parameters and
provider remain unchanged.

## Tested boundary

On 2026-12-19, Linux x64, the [probe](../../../tests/dd/provider.py)
compiled the pinned [bigmongoose 0.9.5 source](https://github.com/SorinS/bigmongoose/tree/5fa62c6577d1df4854e15cdd74c11fedf1a4b251).
For each row of the [B27 type inventory](../b27/README.md#interface-needed-by-the-probe)
the [single-operation probe](../../../tests/dd/provider_imports.py)
checked that exactly one provider import of the expected name and type
was reachable, then attempted the native link. Each named rejection
required linker exit 4 with the matching symbol. The bulk and synthetic
single-operation modules are link checks only. They never execute.
The feature probe would query the actual CPU if supported.

| Direct memory64 path | Fast | Release |
| --- | ---: | ---: |
| goosew v2026.6-5, wtime-aot v0.15.0 | 10 blocked | 10 blocked |
| Same compiler, trusted DD linker | 10 blocked | 10 blocked |
| goosew v2026.6-11, wtime-aot v0.18.4 | 10 blocked | 10 blocked |

Both the [default](default.txt) and [bundled host](bundled.txt)
compilations produced this result, with identical logs after the mode
line. Per host mode there were 52 Wasm import-set checks, 60 separate
single-import rejections, 12 blocked full-provider links with the default
and software-only switches, and six shipped 0.9.1 vector passes. The
shipped path matched independent AESGCM ciphertext and tag bytes and
rejected corrupt ciphertext and tag with output erasure. The 0.9.5
vectors never ran. There is no accelerated time measurement or claim
of a speedup.

## Reproduce

Use the [primary setup](../../../README.md#run-the-tests) and
[secondary checksums](../../../SPEC.md#b18-compatibility-and-performance-checks).
Each command returned 77 for a missing capability. An incorrect type,
unexpected linker error or failed vector is a separate failure. Omit
`--extra build/b18/tools` for the required primary pair alone.
`--source DIR` uses local files verified against the same digests.

```sh
python3 -B tests/dd/provider.py --imports --link-each --portable --extra build/b18/tools
python3 -B tests/dd/provider.py --imports --link-each --portable --extra build/b18/tools --bundled-host
```

A direct runtime or provider update must cover all reachable operations
for the selected entry point. The current native bulk implementation
depends on C. No such dependency is admitted to this candidate. Require
review of real CPU dispatch, memory bounds, key handling, generated code
and side channels, plus the full positive and negative provider tests,
verified TLS conformance and a new [matched worker matrix](../../../SPEC.md#b17-runtime-performance-target).
Neither a link nor a vector alone qualifies a provider. The
[public signature verification cost](../b24/README.md) is a separate
fresh-handshake constraint.
