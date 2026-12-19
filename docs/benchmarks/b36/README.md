# B36 successor provider compatibility

**No usable accelerator on the tested direct targets.** The newer
[SorinS/goose-crypto v0.9.9](https://github.com/SorinS/goose-crypto/tree/eb6a658ddb13c8a3a28a79acb8e41d7ff84e5897)
adds dependencies to the two expensive [worker paths](../b35/README.md).
The full AES-256-GCM probe reaches 13 provider imports and stops at
`gslc_cpu_crypto`. The P-256 verifier reaches four and stops at
`gslc_barrier32`. All 15 distinct imports failed individual native
links. No 0.9.9 vector or accelerated workload ran.

| Entry point | Required functions | Results in both compiler host modes |
| --- | --- | --- |
| AES-256-GCM and provider software switch | [B34 set](../b27/README.md#interface-needed-by-the-probe) plus `gslc_barrier32`, `gslc_aes_modes`, `gslc_aes_ctr_mode` | Both blocked |
| P-256 public verification | `gslc_barrier32`, `gslc_mul_wide`, `gslc_add_carry`, `gslc_sub_borrow` | Blocked |

The barrier has Wasm type (i32) → i32. The arithmetic bindings alone
from the [older public verifier trial](../b20/README.md) cannot provide
its compiler guarantees. No substitute was linked. The provider
[documents](https://github.com/SorinS/goose-crypto/blob/eb6a658ddb13c8a3a28a79acb8e41d7ff84e5897/README.md)
its native C dependency. This check uses only 15 digest-pinned Goose
files and the unmodified public APIs. Source selection excludes C,
package build scripts and every other local file. A changed input
digest was separately tested and rejected before compilation.

## Results and scope

Linux x64 on 2026-12-19, direct memory64 with guard pages, fast -O0
baseline and release -O2. The primary goosew v2026.6-5 module goes
to standalone wtime-aot v0.15.0 and the DD linker. A supplemental
goosew v2026.6-11 module goes to standalone v0.18.4.

* For each of [default](default.txt) and [bundled host](bundled.txt)
  there were 90 independent isolated link rejections and 18 blocked
  vector links for 0.9.9. Each required exit 4 with the exact import
  name after checking reachable Wasm function types. Isolated helper
  modules never run.
* Each mode also ran six [public vector](../../../tests/dd/provider099.goose)
  checks against the selected 0.9.1 module. Every run matched the
  [independent verifier](../../../tests/dd/verify_provider.py) on
  13 valid and 49 rejected public inputs. The same driver targets
  0.9.9 with only the module path changed.
* Logs show the new checks. The remaining lines matched the [B34
  results](../b34/README.md) exactly, including another six shipped
  AES-GCM passes per mode with full ciphertext, tag, corruption
  rejection and output erasure. No part of this compatibility probe
  changes the shipped TLS configuration.

## Reproduce

Use the [primary setup](../../../README.md#run-the-tests) and
[supplemental pins](../../../SPEC.md#b18-compatibility-and-performance-checks).
Set `src` to an unmodified checkout of the above commit or materialize
only the [pinned source files](../../../tests/dd/provider099.py)
in a fresh temporary directory. The script checks every digest before
building. Both commands returned 77, indicating missing support.
Unexpected failures are errors. Omit `--extra build/b18/tools` for a
primary-only probe.

```sh
src=$(mktemp -d)
export src
python3 -B - <<'PY'
import os, subprocess, sys
from pathlib import Path
sys.path.insert(0, "tests/dd")
from provider099 import FILES, REV
for name in FILES:
    target = Path(os.environ["src"])/name
    target.parent.mkdir(exist_ok=True)
    subprocess.run(["curl", "-q", "-fsS", "--proto", "=https", "--retry", "3",
                    f"https://raw.githubusercontent.com/SorinS/goose-crypto/{REV}/{name}",
                    "-o", target], check=True)
PY
python3 -B tests/dd/provider.py --imports --link-each --portable --goose-crypto "$src" --extra build/b18/tools
python3 -B tests/dd/provider.py --imports --link-each --portable --goose-crypto "$src" --extra build/b18/tools --bundled-host
```

A new direct provider needs support for all reachable operations,
including real feature detection and the barrier's compiler semantics,
before functional and timing qualification. Track independent provider,
code generation, timing and side-channel review in the [release matrix](../../../VERIFICATION.md).
