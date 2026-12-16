# Local HTTPS measurements

Reproduce with the [reference harness prerequisites](README.md#independent-dd-reference)
and `python3 -B tests/dd/bench.py --count 20`. The command compiles the
staged DD worker twice, then reports elapsed wall time and file sizes. It
runs each workload with a fresh process, local Python TLS 1.3 peer and
ECDSA chain per exchange, reusing the certificate files. The response is
checked against the DD reference on every iteration. Entries are ordered
runs on a shared machine and will vary with scheduling.

## Initial sample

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
