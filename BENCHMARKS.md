# Local HTTPS measurements

## Matched loopback transfers

Use the [DD prerequisites](README.md#independent-dd-reference) and run

```sh
python3 -B tests/dd/bench.py --profile release --count 30
python3 -B tests/dd/bench.py --profile fast --count 30
```

Both endpoints read the same framed binary POST from a Unix socket and
return framed status, URL, fields and bytes. The harness verifies each
request and response. It compares the Goose DD `client::send` adapter
with DD's unmodified `http_perform` plus the test wrapper. Both measurements
exclude worker JSON, policy, base64 and fallback routing. Those run separately
in `tests/dd/compare.py`. CI runs three measured iterations per case as a
correctness check without performance thresholds.

The sample used the benchmark at `708f4a3`, before the queued-cancellation
preflight poll was added. The pair shares one listener and TLS context per payload. Order alternates
each iteration. Only one request is active. Both peers must negotiate
TLS 1.3 with X25519, TLS_AES_256_GCM_SHA384 and ALPN http/1.1, verify the
same ECDSA chain and name, and send the same fields in any order. Goose
loads DER, libcurl loads PEM. The matched arm suppresses curl's default
Accept and Content-Type, specifies connection close and identity encoding,
and disables its CA cache, connection and session reuse. Each transfer
opens a fresh TCP connection. The server disables tickets, requires a full
handshake and sets TCP_NODELAY. Each client retains its own socket defaults.
Disabling libcurl's default TCP_NODELAY in an exploratory run added about
40 ms to small warm transfers here, so the comparison keeps that default.

Cold covers control socket creation, launch, transfer, verification of
outputs and process exit. Warm keeps each process and libcurl easy handle
alive, discards one checked warmup, and times from writing the command
through validating the result. Neither case exercises pooled connections.
Server and controller work is included. Values are wall-clock milliseconds,
median and nearest-rank p95 over 30 requests per cell on the machine below.

| Profile | Response | Process | Goose median / p95 | DD libcurl median / p95 |
| --- | --- | --- | ---: | ---: |
| Release | 3 B | cold | 53.69 / 84.04 | 13.92 / 20.64 |
| Release | 3 B | warm | 51.86 / 101.97 | 2.33 / 4.96 |
| Release | 64 KiB | cold | 60.23 / 106.32 | 15.33 / 23.55 |
| Release | 64 KiB | warm | 57.06 / 73.31 | 2.62 / 6.01 |
| Fast | 3 B | cold | 55.55 / 69.43 | 13.77 / 31.59 |
| Fast | 3 B | warm | 49.04 / 67.16 | 2.67 / 11.22 |
| Fast | 64 KiB | cold | 64.01 / 104.55 | 15.59 / 27.48 |
| Fast | 64 KiB | warm | 56.73 / 85.59 | 4.40 / 7.34 |

Goose was slower in every cell. Warm release 64 KiB peak process RSS
from Linux VmHWM stayed at 5,852 KiB after warmup. The curl wrapper went
from 8,628 to 8,704 KiB. Goose returned to five open descriptors after
every warm transfer. The reference reported six here. Separate diagnostic
runs observed five or six with a transient socket in libcurl. The harness
reports the reference range and asserts the Goose baseline. Short runs
cannot establish long-term memory bounds or isolate cryptographic cost.

The cold benchmark driver build printed these phase timings. The middle
phase builds the trusted Linux linker using the pinned wtime-aot bootstrap.
The final phase includes temporary directory cleanup. The filesystem cache
was warm, goosew ran without the daemon, and tools and sources were staged.

| Profile | goosew | Linker | AOT | ELF bytes |
| --- | ---: | ---: | ---: | ---: |
| Release | 0.522 s | 2.904 s | 0.438 s | 4,873,602 |
| Fast | 0.320 s | 1.355 s | 0.241 s | 2,656,530 |

## Historical sample and machine

The earlier socket-pair measurements below used the harness at `83a1038`.
Check out that revision separately to reproduce them with
`python3 -B tests/dd/bench.py --count 20`. Use the matched comparison
above for current transfer timings.

Worker sources at `83a1038`, Linux x86_64 6.18.64, Intel Xeon Platinum
8370C, cgroup quota of four CPUs, Python 3.12.14 with OpenSSL 3.5.8,
DD `ca6dff2`, libcurl 8.14.1 with OpenSSL 3.5.7, goosew v2026.6-5 and
wtime-aot v0.15.0. Cold means a new compiler process with the daemon off
and no compilation cache. The filesystem page cache was not cleared.
Downloads, staging, generation of certificates and the oracle build are
outside the timings. Each build was measured once.

| Profile | Direct Wasm64 | Wasm bytes | x64 AOT | ELF bytes |
| --- | ---: | ---: | ---: | ---: |
| Fast | 0.619 s | 1,134,233 | 0.449 s | 3,458,648 |
| Release | 0.870 s | 1,990,957 | 1.312 s | 5,544,536 |

Each row below covers 20 binary POST transactions without reuse or resumption.
The small reply includes two Set-Cookie fields. The larger one contains
all byte values repeated 256 times. p95 uses the nearest rank.

| Path | Reply | Concurrent processes | Median ms | p95 ms | Requests/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fast AOT | 3 B | 1 | 63.01 | 84.44 | 15.3 |
| Fast AOT | 64 KiB | 1 | 77.28 | 117.57 | 11.8 |
| Fast AOT | 64 KiB | 4 | 161.46 | 387.05 | 19.4 |
| Release AOT | 3 B | 1 | 66.50 | 113.43 | 12.4 |
| Release AOT | 64 KiB | 1 | 96.88 | 113.83 | 10.3 |
| Release AOT | 64 KiB | 4 | 153.34 | 278.08 | 22.3 |
| DD libcurl | 3 B | 1 | 38.89 | 59.30 | 27.1 |
| DD libcurl | 64 KiB | 1 | 20.07 | 31.77 | 45.6 |
| DD libcurl | 64 KiB | 4 | 25.77 | 40.43 | 125.8 |

The Goose path was slower in this sample. Its times include socket-pair
I/O, worker JSON parsing, base64, serialization and reading the result
from a temporary file. The oracle uses loopback TCP, the native transfer
adapter and a Python conversion to the expected worker result. Those
differences, process startup and the small sample prevent attribution of
the gap to any one component. In-process throughput, connection reuse,
peak resident memory and sustained saturation remain unmeasured.
