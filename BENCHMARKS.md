# Local HTTPS measurements

## TLS and buffer probes (B3)

Run `python3 -B tests/dd/bench.py --profile release --nodelay on --costs --count 12`.
The B2 protocol and validation checks below apply to this run. Both clients
report warm-worker /proc minor and major page fault deltas, descriptor range
and peak RSS. File pages may already be cached. These counters cannot measure
CPU cache misses. The client reloads and parses its trust file per exchange.
Trust read includes host path lookup. Client construction includes entropy.
KEM includes DRBG seed generation. The fallback span includes serialization.
Handshake feed contains shared secret, chain validation and CertificateVerify.
AEAD totals span all TLS 1.3 protected records, including the handshake.
Do not add nested times. The two append probes include growable buffer
allocation and copy. goosew exposes capacity only for limited arrays.
Report bytes and append counts, without inferring heap allocation sizes.
Probe overhead matters for small spans. Timings have no CI thresholds.

Initial unoptimized release run, 12 warm 64 KiB transactions. Median
ClientHello cost 22.73 ms, including 1.06 ms ML-KEM, 10.99 ms ECDH and
10.07 ms regenerating the same ECDH public value for the fallback. Chain
validation and CertificateVerify took 11.37 and 11.49 ms. This identified
a candidate to remove redundant work within one flight. See B3 in SPEC.md.

### Matched single-flight optimization

Run both commands for each of `fast` and `release` from a clean checkout
with the [DD prerequisites](README.md#independent-dd-reference).

```sh
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-shares --count 36
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-shares --costs --count 12
```

The extra arm reverses only [share-public.patch](scripts/share-public.patch)
in the disposable benchmark build. Both AOT clients retain explicit roots.
The three clients use all six orders cyclically. Each round has a separate
TCP connection and new verified handshake per client under B2. The server
requests X25519. Goose also offers a hybrid key share. The unmodified DD
libcurl adapter uses its TLS library's offer list, so this measures service
cost, without forcing identical client algorithms. New processes include
startup and exit. Warm workers each get one excluded warmup exchange.
No TLS sessions, connection pools or acceptance decisions are reused.

The following uninstrumented run used the machine and tool versions below.
Entries show median / nearest-rank p95 in ms. The last column gives the
median of the 36 within-round differences (original minus optimized) and
the number of faster optimized transfers. It is computed before sorting.

| Profile | Reply | Worker | Original shares | Optimized shares | DD libcurl | Paired saving ms / faster |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| release | 3 B | cold | 54.06 / 79.29 | 41.43 / 74.92 | 14.69 / 23.13 | 12.88 / 30 |
| release | 3 B | warm | 59.60 / 93.47 | 42.41 / 68.21 | 3.01 / 7.38 | 14.20 / 34 |
| release | 64 KiB | cold | 59.99 / 82.78 | 47.86 / 78.25 | 14.42 / 19.75 | 11.37 / 34 |
| release | 64 KiB | warm | 61.53 / 82.70 | 45.70 / 86.30 | 3.13 / 8.00 | 15.23 / 30 |
| fast | 3 B | cold | 54.83 / 74.48 | 47.05 / 75.81 | 14.67 / 27.83 | 8.29 / 31 |
| fast | 3 B | warm | 51.56 / 84.66 | 51.13 / 83.91 | 2.66 / 7.57 | 1.95 / 21 |
| fast | 64 KiB | cold | 66.10 / 135.56 | 62.62 / 135.13 | 17.02 / 28.51 | 5.62 / 27 |
| fast | 64 KiB | warm | 70.31 / 126.32 | 63.70 / 112.99 | 3.26 / 6.76 | 8.53 / 27 |

There is substantial scheduling noise. Release warm 64 KiB p95 increased,
and the fast warm 3 B median moved little. The remaining gap is large.
For the 36 warm 64 KiB release transfers, optimized Goose stayed at 5
descriptors and 6128 KiB peak RSS, with 36 minor faults. Libcurl used
5–6 descriptors, 8632 to 8704 KiB peak RSS and 626 minor faults. Both
reported zero major faults. No extrapolation to production traffic.

Median client spans in ms for the separate 12-round instrumented release
run with warm workers and 64 KiB replies follow. These times do not
estimate the full effects of changing an allocator or CPU cache.

| Span | Original | Optimized |
| --- | ---: | ---: |
| Read trust file | .070 | .074 |
| Construct client | .703 | .720 |
| Parse trust roots | .040 | .039 |
| ClientHello | 20.547 | 11.584 |
| ML-KEM generation | .916 | 1.011 |
| ECDH generation | 9.540 | 10.236 |
| Construct fallback | 9.421 | .00051 |
| Shared secret | .710 | .837 |
| Validate chain and identity | 9.954 | 11.283 |
| Verify handshake signature | 10.120 | 10.975 |
| AEAD seal | .031 | .032 |
| AEAD open | 5.617 | 6.242 |
| Allocate and copy records | .0047 | .0052 |
| Append response, including growth | .0104 | .0119 |

The optimized median included 66,178 bytes across protected record copies
and four appends for 65,536 response bytes. Removing one duplicate public
value calculation involves no new secret-dependent branch or lookup.
The benchmarks and vectors provide no independent side-channel assurance.
Trust and live connection caching remain outside the tested policy.

## Controlled TCP_NODELAY comparison (earlier B2 baseline)

Run `python3 -B tests/dd/bench.py --count 30 --profile release` with the
[DD prerequisites](README.md#independent-dd-reference). Repeat with
`--profile fast`. CI runs three samples for all modes in both profiles.
Use `--nodelay default`, `--nodelay off` or `--nodelay on` for one arm.
The workload, ECDSA trust, peer, alternating client order and fresh TLS 1.3
connections are as in B1 below. Only the matched test wrapper sets curl
options. The old adapter, consumer defaults and library API are unchanged.

Readback showed a default of **0 for Goose and 1 for libcurl**. A local
strace of the original pair showed no client setsockopt for Goose and
TCP_NODELAY=1 before curl's connect. For a syscall cross-check use
`strace -f -e trace=execve,connect,setsockopt,getsockopt python3 -B tests/dd/bench.py --count 1`
and separate worker, curl and server PIDs. Never use traced runs for timings.
Every arm requires getsockopt success on all three sockets. The fixture's
accepted socket stays at 1. libcurl uses CURLOPT_TCP_NODELAY and checks
the remembered fd in its pre-request callback. Goose sets the option after
SO_ERROR and reads it back before the first write. Until goose-linux
supplies a reviewed option, [the test bridge](tests/dd/nodelay_runner.inc)
adds two private operations (16 read, 17 write) to a temporary copy of the
pinned trusted wt_socket runner only for bench_worker. No bridge code runs
in ordinary workers or WASI guests.

One untraced release run on the machine below. Times are median / p95 in
ms, 30 observations per cell. Control repeats use the original defaults.

| Client setting | Reply | Process | Goose | DD libcurl |
| --- | --- | --- | ---: | ---: |
| default | 3 B | cold | 51.50 / 57.45 | 14.13 / 16.81 |
| default | 3 B | warm | 50.42 / 57.80 | 2.43 / 4.07 |
| off | 3 B | cold | 52.21 / 57.06 | 56.98 / 72.08 |
| off | 3 B | warm | 50.87 / 66.02 | 43.94 / 47.85 |
| on | 3 B | cold | 52.80 / 69.91 | 13.91 / 17.32 |
| on | 3 B | warm | 49.70 / 57.71 | 2.36 / 3.05 |
| default | 64 KiB | cold | 57.62 / 73.35 | 13.75 / 19.09 |
| default | 64 KiB | warm | 55.10 / 62.00 | 3.21 / 8.11 |
| off | 64 KiB | cold | 57.84 / 78.53 | 57.91 / 106.51 |
| off | 64 KiB | warm | 59.01 / 70.09 | 43.82 / 53.40 |
| on | 64 KiB | cold | 58.67 / 74.19 | 14.74 / 26.36 |
| on | 64 KiB | warm | 57.09 / 64.37 | 3.01 / 9.38 |

Warm 64 KiB phase medians in ms from the controller's monotonic clock.
The boundaries are command dispatch, TCP accept, server handshake return,
complete POST receipt, response sent and peer closure observed, and checked
result. Individual medians need not add to the total.

| Client | Setting | To accept | TLS | Request | Response | Finish |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Goose | off | 23.151 | 27.697 | .065 | 7.195 | .191 |
| curl | off | .311 | 1.993 | 41.170 | .375 | .136 |
| Goose | on | 23.439 | 25.980 | .066 | 6.642 | .173 |
| curl | on | .331 | 2.083 | .063 | .266 | .186 |

The roughly 41 ms delay appears between curl's handshake and POST receipt
with NODELAY off. Goose's request interval stayed below 0.1 ms in both
arms. The Goose median gap persisted with NODELAY enabled. Its pre-accept
interval includes local preparation of the first TLS flight. These elapsed
intervals alone do not identify which algorithm consumed time.

### Client-side attribution

Use `python3 -B tests/dd/bench.py --profile release --count 30 --nodelay on --costs`.
This builds a separate, instrumented AOT binary. [The profiler](tests/dd/instrument.py)
wraps calls in disposable staged sources with monotonic clocks and sends
aggregate durations and byte counts after each validated reply. No request data or
key material enters the timing record. The ordinary benchmark has no added
clocks inside the client. CI smoke-tests the instrumented build separately.

Median client wall times in ms from this separate 30-sample release run,
both clients using NODELAY. Compare within this sample. Scheduling varies
between builds. The nested hello column is part of start.

| Warm reply | Whole Goose | Start | Of which hello | Connect call | Poll | Socket reads + writes | Handshake feed | Body feed | Whole libcurl |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B | 46.67 | 19.628 | 19.556 | .110 | 1.026 | .074 | 23.556 | .365 | 2.29 |
| 64 KiB | 52.09 | 19.658 | 19.586 | .099 | .977 | .097 | 23.193 | 6.022 | 2.60 |

Start covers request preparation through ClientHello generation. Hello
times tls::client_start, including the configured key shares. Connect
times nonblocking start_connect. Poll sums readiness waits, including
connect completion. Handshake feed includes peer verification and queuing
the protected request. Body feed covers TLS processing and HTTP framing.
These are totals for selected calls, excluding controller IPC, configuration
I/O, copying results and cleanup outside them. The measurements prioritize
profiling the two TLS paths with validation and group policy intact.
No individual primitive was timed and no algorithm change follows from
these samples.

## Earlier B1 loopback transfers at 708f4a3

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
