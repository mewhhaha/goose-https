# goose-https

goose-https is an experimental HTTP/1.1 client written in Goose and built
with `goosew → wtime-aot`. Its goal is to give [DD](https://github.com/mewhhaha/dd/blob/main/src/platform/http.goose)
an opt-in alternative to libcurl and bring verified HTTPS to
[wtime’s WASI host](https://github.com/mewhhaha/wtime/issues/15).

The library handles HTTP framing and TLS 1.3 verification. The host owns
egress policy, name resolution, sockets, backpressure and deadlines.
The [client API](#driving-one-buffered-exchange) supports GET, HEAD and
fixed-length POST. The [wtime bridge](#wtime-wasi-host-boundary) uses a
preconnected stream.

The public client drives one exchange at a time. A staged DD adapter supports
bounded, [opt-in connection reuse](#opt-in-serial-dd-connections) for one owner.
General pooling, HTTP/2, automatic redirects and unrestricted system trust are
outside the supported scope. **Keep libcurl as the production default.** The current
DD/wtime defaults have not changed. Independent security review and production
trust and durability gates are tracked in [VERIFICATION.md](VERIFICATION.md).

## Benchmarks against DD’s libcurl

**DD with libcurl 8.14.1 and OpenSSL 3.5.7 was faster in all four cases.**
The [B19 worker](docs/benchmarks/b19/README.md) compares every trusted
CA file byte and checks EOF on the open descriptor in one host call.
On reused connections, median latency dropped **72% for 3 B** and
**14% for 64 KiB** against the paired B18 worker. Fresh results were
mixed, including a 4.2% p95 increase for 3 B. The [profiling results](BENCHMARKS.md#b19-exact-ca-file-comparison)
show what still dominates each request. The separate [staged server check](docs/benchmarks/b28/README.md)
remains blocked. Both interpreted profiles missed a three-second lease.
Both native profiles passed that run, though fast missed expiry in an earlier run.

A [separate P-256 trial](docs/benchmarks/b20/README.md) cut fresh release
latency by 51% at 3 B and 41% at 64 KiB against its paired B19 build. It
failed the fast 3 B reuse p95 gate and still lost to stock in every cell.
Combining the [0.9.7 verifier](docs/benchmarks/b38/README.md) with
two setup changes cut fresh release medians by 41–53% on two CPUs.
The [matched 64 KiB charts](docs/benchmarks/b43/README.md#matched-release-traffic)
show the remaining gap to stock and the 15.5% reuse p95 regression on
the second CPU. The [TLS profile](docs/benchmarks/b39/README.md) separates
setup, signatures and record protection. The charts below retain the
selected worker.

Each column shows the median of six release rounds for p50 and p95 separately.
Lower is better. The charts start at zero and use different time scales.
Reuse is opt-in and limited to one owner. Streaming does not opt into reuse.

| Body | Connection | Goose p50 / p95 | Stock libcurl p50 / p95 |
| --- | --- | ---: | ---: |
| 3 B | Fresh TLS | 33.438 / 50.772 ms | 2.9335 / 5.661 ms |
| 3 B | Opt-in reuse | 0.378 / 0.724 ms | 0.157 / 0.359 ms |
| 64 KiB | Fresh TLS | 42.912 / 62.227 ms | 3.3955 / 6.3505 ms |
| 64 KiB | Opt-in reuse | 7.4955 / 10.3115 ms | 0.503 / 1.156 ms |

![Fresh TLS connection, 64 KiB response. Median and p95 in milliseconds were 42.912 and 62.227 for goose-https, versus 3.3955 and 6.3505 for DD with libcurl.](docs/benchmarks/https-64k-fresh.svg)

![Opt-in reused connection, 64 KiB response. Median and p95 in milliseconds were 7.4955 and 10.3115 for goose-https, versus 0.503 and 1.156 for DD with libcurl.](docs/benchmarks/https-64k-reused.svg)

### What the benchmark measures

The [B17 workload](SPEC.md#b17-runtime-performance-target)
ran on Linux x86-64 with a four-CPU quota using release AOT. All
three workers sent the same three-byte binary POST to a loopback TLS 1.3 server
and received a fixed-length response. All negotiated X25519 and
`TLS_AES_256_GCM_SHA384`. The driver rotated the order of the three workers and timed
24 requests per client and connection mode in each round after one
excluded warm-up. Each round used new workers.

- **Fresh** used 25 separate connections per client including warm-up.
  Every connection performed a full handshake, with session resumption off.
- **Reused** used one connection per client including warm-up. All
  workers checked the same certificate and hostname at establishment.
- All used TCP_NODELAY and the same 149-root CA file. libcurl could
  cache the CA file. Goose rechecked it on each request.

The timer runs from submitting the worker command to receiving the
complete binary result. It excludes process startup, DD’s JSON handling
and queueing. These local measurements do not predict production latency.

### Reproduce the comparison

Use the [direct build setup](#run-the-tests), [DD reference dependencies](#independent-dd-reference)
and Debian’s [pinned CA package](tests/dd/distro.py) `20250419+deb13u1`.
Follow [the trial instructions](docs/benchmarks/b19/README.md#reproduction) to regenerate
the graphs’ source measurements. To check the recorded rounds locally, run

```sh
python3 -B tests/dd/b17.py docs/benchmarks/b19/release-wall.txt
```

The [earlier two-client comparison](BENCHMARKS.md#b16-matched-64-kib-responses)
used another revision and different host conditions.

## Integration coverage

See the [production verification matrix](VERIFICATION.md) for release gates
and the [review packet](REVIEW.md) for the underlying evidence.

The [DD native handoff](DD_ABI.md) binds six HTTP and five WebCrypto calls
in a disposable build. A closed DNS and TLS fixture exercises DD JS fetch
and a [bounded WebCrypto subset](DD_ABI.md#d31-bounded-webcrypto-provider)
covering digests, HMAC, AES-GCM, PBKDF2 and HKDF. The
[full JS exercise](DD_ABI.md#d33-full-server-js-exercise)
runs the same cases inside an instrumented native server. The
[worker tests](DD_ABI.md#d36-native-module-and-service-comparison)
compare that server with stock Node WebCrypto and check key isolation
when DD cancels work, reuses a slot or replaces a deployment in memory.

The [persistent gate](DD_ABI.md#d39-persistent-js-worker) exercises
verified HTTPS and WebCrypto through a deployed JS worker across
replacement, restart and storage-backed rollback. The
[concurrent publication tests](DD_ABI.md#d43-concurrent-persistent-publications)
bind two permanent workers to signed releases and check retained traffic,
key isolation, partition expiry and revocation.

The [recovery cases](DD_ABI.md#d44-interrupted-sql-selection-and-runtime-publication)
interrupt publication before and after SQL selection. Two points remain
unverified at this checkpoint, inside the SQL transaction and between
runtime publication and the client acknowledgment.

For the [composed server suite](DD_ABI.md#d38-shared-persistent-native-gate),
use the [pinned sibling histories](DD_ABI.md#d28-registered-http-experiment).
The fixture covers small deployments. Larger writes can return HTTP 503,
and the outbound queue caps each result at 61,440 bytes.

## Run the tests

See [SPEC.md](SPEC.md) for the contract and uncovered gates, and
[AGENTS.md](AGENTS.md) for the short-term plan and longer-term architecture.

Use Linux x86_64 with Git, curl, GNU tar, patch, sha256sum, Python 3.11+
and OpenSSL 3. The script downloads and verifies the Linux archives of
[goosew v2026.6-13](https://github.com/mewhhaha/goose-to-wasm/releases/tag/v2026.6-13)
and [wtime-aot v0.18.32](https://github.com/mewhhaha/wtime/releases/tag/v0.18.32).

```sh
sh scripts/toolchain.sh
export PATH="$PWD/build/tools/goose-to-wasm-v2026.6-13-linux-x64/bin:$PWD/build/tools:$PATH"
python3 -B tests/test.py --profile fast
python3 -B tests/test.py
```

Both commands build direct Wasm64 and run native Linux binaries generated by
`wtime-aot --backend x64`. Fast selects `-O0` and `--baseline`. Release uses
`-O2` and the optimizing backend. The explicit 65535-page virtual memory
ceiling leaves room for Goose's activation stack and array regions.
For secondary checks use Node 24 and `--target wasm32` or `--target wasm64`.
A run of either secondary target leaves the native gate untested.

The first run fetches five pinned source snapshots from GitHub. Later runs
reuse the local Git objects in `build/deps`. [scripts/prepare.py](scripts/prepare.py)
stages sibling modules in `build/` and adjusts import paths. Edit `src/`,
since staging regenerates the copies. Upstream bignum currently emits two
deprecation warnings for `copy_into`.

The [staging patch](scripts/explicit-roots.patch) avoids arrays of owned byte
arrays in the reachable X.509 code. Without it this compiler omits the
`goose.reserve` export required by the AOT host for arguments and stdin.
The extension IDs and subject alternative names borrow the original DER.
The system root branch fails with unknown issuer. The chain verifier, DNS
matching function and cryptographic algorithms are unchanged. Only pass
explicit DER trust roots. Revisit this patch on compiler and upstream updates.

[gcm-tag-size.patch](scripts/gcm-tag-size.patch) adds an explicit expected
tag size to an opt-in Bigmongoose verifier for DD WebCrypto. The TLS
entry point still requires a full tag. Replace the patch when the pinned
dependency provides equivalent authenticated decryption.

[share-public.patch](scripts/share-public.patch) copies the existing public
ECDH part of the hybrid share into the same ClientHello's fallback entry.
The upstream code derives that same value twice.
[x25519-return.patch](scripts/x25519-return.patch) binds the X25519 public
point to a local before returning it from the share builder, avoiding a
measured cost on both AOT profiles. The group list, randomness,
retry handling and peer verification remain in the pinned TLS library.
[tests/crypto.goose](tests/crypto.goose) checks key shares against the
original public value calculation plus X25519 and AES-GCM vectors.
See [the comparison](BENCHMARKS.md#matched-single-flight-optimization).
Recheck both changes on compiler and dependency updates. Remove each when
it stops providing a measured benefit.

[verification-inputs.patch](scripts/verification-inputs.patch) carries the
leaf expiry from a successful path check into the current handshake and
borrows already checked public-key bytes through digest verification.
Candidates are scanned once and grouped in their original order by key
identifier match. The hash and exact byte comparisons remain mandatory.
The extra list holds indices only for nonpreferred matching subjects.
All ordinary callers still enter through certificate and algorithm checks.
No certificate, decision or key is saved for another exchange. Re-evaluate
this patch against upstream on each dependency update. See [B4](BENCHMARKS.md#certificate-verification-profile-b4).

[tests/protocol.goose](tests/protocol.goose) exercises validation, byte-at-a-time
parsing and limits. [tests/client.goose](tests/client.goose) drives the public
API over a socket pair. The AOT process uses stdin/stdout for ciphertext
and stderr for results. Only the fixture directory is granted to the host.
Python's TLS server checks SNI, ALPN and the exact binary POST. It generates
ephemeral CA and leaf keys in a temporary directory. No external HTTPS service
is involved in the exchanges.

The generator checks the OpenSSL path errors for a missing issuer, a
corrupted signature and client-only EKU. DD/libcurl can report a generic
SSL connection error for the corrupted signature. The comparator requires
rejection without an HTTP request. A separate AOT test signs a synthetic
RFC 8446 §4.4.3 transcript using OpenSSL and checks the pinned library's
CertificateVerify handler with the original, altered message, altered
signature and a non-signing leaf. This isolates signature verification
from the real record-layer interoperability tests.

## Driving one buffered exchange

1. Create a fresh `https::Client {}` and an empty `u8[>..]` output buffer.
   Call `https::start` once. Supply an ASCII DNS hostname, port, a nonempty
   concatenation of trusted DER certificates, method, escaped path with
   optional query, CRLF-terminated header lines without a blank line, and body.
2. Flush **all** output in order and clear the buffer. While
   `https::active(client)`, pass received ciphertext to `https::feed` and
   repeat. Use bounded reads, for example 16 KiB, since the TLS engine can
   buffer the decrypted batch. Flush terminal output too, including a TLS
   alert or close notification, if the transport is still usable.
3. On EOF or transport failure while active, call `https::stop(client, false)`.
   For cancellation or timeout, discard unsent output, call
   `https::stop(client, true)`, and close the connection. Preserve the host's
   own I/O error or deadline reason. The protocol cannot interrupt a blocked
   host call.
4. Only consume `client.response` for `https::COMPLETE`. The result includes
   `status`, final `headers` in wire order including repeated fields and their
   CRLFs, and `body` with chunk framing removed. There is no status line
   or final blank line in `headers`. HTTP errors like 404 are valid responses.
   Discard the connection and client after any terminal state.

```goose
import std;
import https;

// roots_der comes from the caller's trust configuration.
var client = https::Client {};
var out: u8[>..] = [];
https::start(client, "example.org", 443, roots_der, "GET", "/v1?a=1",
             "Accept: application/json\r\n", "", out);
// Send out, then call https::feed(client, received, out) for each read.
```

Treat client internals as read-only. The hostname supplies SNI, certificate
identity and Host. The library offers only HTTP/1.1 via ALPN and accepts an
absent selection. It queues the request until the TLS engine reports both
a complete handshake and a verified peer. Empty and malformed root inputs
fail without falling back to system trust. The host must provide secure
random bytes and an accurate wall clock through the Goose OS interfaces.

| State | Meaning |
| --- | --- |
| `HANDSHAKE`, `READING` | Flush pending records and continue |
| `COMPLETE` | One framed final response |
| `BAD_REQUEST`, `BAD_ROOTS` | Invalid local input |
| `TLS_ERROR` | TLS failed. Inspect `client.conn.alert` and `client.conn.error` for upstream diagnostics |
| `BAD_RESPONSE`, `TRUNCATED` | Invalid or unsupported framing, or an incomplete exchange |
| `CANCELLED` | Host stopped the exchange |

## Streaming

Use `https::start_stream(client, host, port, roots_der, method, target,
fields, upload_size, response_limit, out)` for known-length uploads and a
drainable response. Both byte counts must be between zero and 1 GiB. Only
POST permits a nonzero upload. The host owns the pacing.

- While in `UPLOADING`, call `https::write(client, bytes, out)` with 1 to
  16384 bytes, up to `client.upload_left`. Flush each batch. Continue to
  pump inbound records, since an early final response stops the upload.
- Feed up to 65536 ciphertext bytes per call. After each successful feed,
  including the one returning `COMPLETE`, pass `client.response.body[..]`
  to the sink. Pause reads while it is blocked. Call `https::consume(client)`
  after the sink accepts that batch. The next feed with undrained bytes
  fails with `STREAM_ERROR`, as does an invalid upload size during writing.
  `client.response.received` counts all delivered and pending body bytes.
- Streamed bytes are provisional until completion. A later error or
  cancellation invalidates the response. Hosts requiring atomic results
  should stage data until `COMPLETE`. On cancellation, stop the producer,
  discard unsent bytes and close the host transport.

[The native streaming tests](tests/stream.py) hold back the rest of the
response until the sink reports its first batch, check all 8,388,609 bytes
of a large transfer and cover chunk boundaries, overrun, early rejection,
backpressure misuse, aggregate length limits and mid-body cancellation.
The staged DD worker continues to use its original buffered interface.

## Scope and remaining work

- [http1.goose](src/http1.goose) works independently of TLS and sockets.
  GET, HEAD and POST are supported. Only POST takes a body. The encoder
  owns Host, length, connection and encoding negotiation. By default it sends
  `Connection: close` and requests identity encoding. Content coding, if
  returned anyway, is preserved. Request and response bodies are buffered
  up to 8 MiB each. Limits also include an 8 KiB target, 8 KiB field lines,
  64 KiB of caller fields and 64 KiB of aggregate response metadata including
  chunk lines and interim responses.
- Body-bearing responses require one Content-Length or plain chunked framing.
  Close-delimited bodies, duplicate lengths, chunk extensions, nonempty
  trailers, protocol upgrades and HTTP/2 are unsupported. Redirects are
  returned to the caller. URL parsing, IP literals, proxies, unknown-length uploads,
  decoding outside the staged DD worker, general connection pooling and automatic redirects remain open.
- [https.goose](src/https.goose) uses SorinS
  [goose-tls](https://github.com/SorinS/goose-tls/tree/v0.9.1),
  [bigmongoose](https://github.com/SorinS/bigmongoose/tree/v0.9.1),
  [x509goose](https://github.com/SorinS/x509goose/tree/v0.9.1),
  [asn1goose](https://github.com/SorinS/asn1goose/tree/v0.9.1) and
  [entropygoose](https://github.com/SorinS/entropygoose/tree/v0.9.1).
  Version 0.9.1 keeps crypto in Goose. The newer bigmongoose 0.9.5 uses native
  CPU helpers. The OpenSSL command and Python TLS implementation are fixture
  dependencies only.
- DD still needs scheduler integration, URL normalization, redirect policy
  for non-worker callers, production slot wakeups, stacked codings and
  a production rollback mechanism. wtime needs resolver and trust-store integration,
  WASI Preview 2 and 3 guest dispatch and comparison against the Rust host.
  Public PKI interoperability, sustained concurrent load and a security
  audit remain open.

## Independent DD reference

Run `python3 -B tests/dd/reference.py` with the above PATH plus GCC, libc
headers and the libcurl 8.14.1 OpenSSL development package (Debian 13).
The independent fixtures also require `libbrotli1` 1.1.0 and `libzstd1`
1.5.7. Only the Python harness calls these encoders.
Each native CI job requires this separate reference step. It fails on
version mismatch. The network bootstrap downloads five SHA-256 checked
files from DD commit `ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae` into
`build/dd/`. All exchanges then stay local.

The test-only executable includes DD's unmodified `host/native/curl.c` and
calls its `http_authority`, `http_perform`, `http_take` and cancellation flag.
It sets an ephemeral CA and a curl connection mapping to a loopback listener,
disables ambient proxies and leaves certificate and hostname checks enabled.
It uses the worker's zero redirect budget. It tests binary and chunked
responses, a redirect, gzip, three certificate failures, cancellation while
waiting for a partial body, a stalled-body timeout and truncated TLS.
This records the original adapter behavior independently. The executable
is never linked to Goose. No GCC or libcurl is needed for either AOT build.

## Opt-in DD boundary test

Run `python3 -B tests/dd/compare.py` with the reference dependencies above
and Python 3.12+ or 3.11.4+ with tarfile extraction filters. Repeat with
`--profile fast`. CI requires both.
This is a build-time opt-in inside `build/`. [stage.py](tests/dd/stage.py)
extracts DD's original `allowed_destination` and `transfer_one`, its request
and response types, header builder and final-header helpers. It substitutes
[the adapter](integrations/dd/adapter.goose) for native authority parsing and
sending. The worker executes as direct Wasm64 compiled by wtime-aot x64.
The [Linux driver](integrations/dd/tcp.goose) opens real nonblocking TCP
after policy and request validation. Its trusted test host maps the logical
authority to a loopback port, supplies the CA and owns the cancellation fd.
[The build](tests/dd/native.py) verifies a private goose-linux snapshot and
uses wtime source at the bridge revision below to bootstrap a private
socket-aware linker with the pinned wtime-aot. The shipped compiler by
itself cannot resolve these imports. These executables have process-level
descriptor access. Use them only with trusted code. No DD checkout, release
binary, deployment or default transport changes.

- The staged worker accepts canonical HTTPS DNS authorities with a path,
  GET, HEAD and fixed-length POST. It requires redirect following to be off.
  Authority checking and sending share one parser. Compare canonical inputs
  only. URL normalization, address selection, DNS and proxies remain open.
- The harness compares worker JSON against DD/libcurl on binary POST, GET
  with interim and chunked responses, HEAD, redirect and 404. It verifies
  denial before TCP connect, certificate failures and early EOF. The host
  polls the network and a dedicated cancellation descriptor together,
  checking one deadline across connect, TLS and body. The peer keeps the
  connection open during handshake and partial-body stalls. A controller
  signals cancellation independently. The [slot tests](#dd-slot-reuse-and-direct-queue-support)
  cover process isolation and slot reuse. Same-process concurrency is open.

### Optional DD content decoding

In the staged worker, host mode `goose-coded` sends
`Accept-Encoding: deflate, gzip, br, zstd`. The `goose` mode requests identity as
before. Both handle one gzip member, zlib-wrapped deflate stream,
Brotli stream or Zstandard frame.
The core client remains independent of codecs. Its optional final argument
`advertise_codings` to `https::start` only selects the request field.
Only enable it when the calling host will perform the decoding.

[The pinned shared decoder library](vendor/goose-codecs/README.md) drains into
4 KiB output batches. It checks cancellation and deadlines between batches
and limits both encoded and decoded bodies to 8 MiB. DD still requires a
complete result. Only after successful framing and integrity checks does DD
publish the body and filter the original length and coding fields. Invalid,
stacked or unsupported codings fail without replay. [The tests](tests/dd/coding.py)
run under `compare.py` in both profiles. Large worker JSON replies use a
temporary file so the controller can continue servicing the TLS peer.

### Linux CA fixtures

The staged `goose-bundle` mode selects a [bounded snapshot loader](integrations/dd/trust.goose).
The supervisor grants one dedicated directory. The worker reads only its
regular file `ca-certificates.crt`, validates every CA and supplies the
complete pool to the unchanged TLS verifier. This mode requests identity.
It requires a trusted local directory, immutable files and atomic replacement.
A bad entry fails the whole load before connect. The request cannot choose
a trust source. See [D5](SPEC.md#d5-explicit-linux-ca-snapshot) for limits.

The separate `goose-installed` mode accepts a supervisor-provided
snapshot of a Linux CA bundle in the same file. It preserves all supported
anchors in order, including expired roots. The existing verifier checks
time on the selected path. A chain relying on an expired anchor fails.
Explicit `goose-bundle` still rejects an expired entry before connecting.
Malformed or unsupported entries fail the whole load. See [D6](SPEC.md#d6-installed-linux-ca-bundle-policy)
for supported keys, constraints, and the historical RSA self-signature label.

Run `python3 -B tests/dd/distro.py --profile release` and repeat with
`--profile fast` on Debian with `ca-certificates=20250419+deb13u1`.
CI requires exact DER equality for all 148 package roots, rejection of
the fixture by the original package, and matched DD/libcurl loopback
outcomes for mixed and renewed anchors. No system store changes are made.
[D7](SPEC.md#d7-worker-owned-trust-generations) adds two opt-in layout
choices, `goose-debian` and `goose-rhel`. The trusted supervisor supplies
the prefix and grants only the chosen directory. Explicit sources take
precedence. Missing or malformed files fail before TCP, with no secondary
lookup or replay. There is no environment search or automatic distro probe.

Each serial worker reopens the file, checks its full contents and import
time window and reuses one immutable parsed pool on a hit. After an atomic
rename, the next open observes the replacement. Each handshake takes its
own copy and verifies the peer. [The rotation test](tests/dd/rotation.py)
holds three old TLS connections open while a fourth worker refreshes,
rejects removed trust, handles broken updates and recovers. The test uses
packaged Debian roots and synthetic filesystem layouts. Local distrust,
active distribution policy and public PKI remain open. Keep system trust
on libcurl pending [independent review](SECURITY_REVIEW.md).

### Rollback in the test build

The host chooses the dispatch mode outside the request JSON. The staged
worker applies DD policy before either path. `goose` requires explicit
DER roots. `curl` selects the existing adapter. `decode` preselects it for
stacked content decoding such as `gzip, br`, and `system` leaves trust configuration to libcurl.
An unknown mode or unavailable fallback fails closed. The loopback harness
admits only two fixture authorities at the test-only legacy endpoint.
It reuses DD's request and response handling around a framed pipe in
place of its native transfer and take calls. The other process calls the
unchanged DD `curl.c`. This isolates the C dependency in the comparison.

`compare.py` counts legacy transfers, checks for unexpected connections,
and compares complete DD JSON results on both transports. It also tests
policy denials in all modes, rejection of the untrusted fixture by system
trust, wrong host and expired certificates, decoded gzip with its original
encoding and length removed, an unavailable legacy process and no replay
after failure. During a stalled binary POST the one-shot adapter passes
the timeout to DD and a test-only watcher translates a cancellation wakeup
to DD's native flag. Tests require the expected timeout and abort errors
at the worker JSON boundary. The matched benchmark omits the watcher.
System trust success, production IPC, the old adapter's resource limits,
in-process scheduler cancellation and deployment rollback remain open.

Run `python3 -B tests/dd/bench.py --count 30` in each profile for paired
startup and persistent-process timings. See [measurements](BENCHMARKS.md)
for the enforced wire contract, setup and limitations.

## wtime WASI host boundary

Run `python3 -B tests/wtime/check.py` or add `--profile fast`. CI requires
both profiles. The script stages Goose modules from wtime at
`5349e35a9270489c0b3c622598d2223ea6611d55` and compiles the reachable
bridge and fixture with direct Wasm64 and wtime-aot x64. The
`--reachable-program` flag limits lifetime checks to reachable code.
Checking all imported wtime bodies with this goosew release also reports
lifetime errors in unrelated component and filesystem paths.

[The bridge](integrations/wtime/bridge.goose) takes a real `wwasi::HttpRequest`,
requires an explicit host and port grant before TLS and converts the
response to `wwasi::HttpResponse` using wtime's header parser and byte
arena. The fixture checks denial before a grant, wrong-port denial,
a verified binary POST under both Preview 2 and Preview 3 field-accounting
modes, repeated normalized fields, host limits, and WASI certificate error
13 for an untrusted CA. This uses a preconnected stream. It does not enable
wtime guest HTTPS, change its default transport, run its DNS/reactor paths,
or establish Rust host parity.

## DD slot reuse and direct queue support

The same `tests/dd/compare.py` command stages DD's original four-worker
pool, bounded queues, slots, cancellation, completion and joined shutdown.
[The shared goose-linux L21 scheduler](SPEC.md#p4-full-dd-worker-startup-and-queues)
gives worker startup its own 256 KiB cap. Queue packets stay limited to
64 KiB. The staged pool returns an error for worker JSON over 60 KiB
to avoid a failed qput after dispatch. Single-transfer tests still
exercise the independent 8 MiB limit.

The shared runner exercises 16 slots, eventfd cancellation and completion,
realm and sequence ownership, expired certificates, timeouts, chunked
Brotli, excessive Zstandard results, descriptor counts and four joined
clone workers. The supervisor stands in for DD's JavaScript event loop.
Keep this separate from the consumer default.

Run `python3 -B tests/dd/thread_probe.py` and repeat with `--profile fast`.
The [single-program control passes](SPEC.md#direct-thread-host-compatibility-contract).
All three probes compile to direct Wasm64. The standalone and
socket-aware linkers reject `goose.hardware_threads` even for an unused
thread_fn. The private goose-linux scheduler passes the typed affinity
check, marker and worker ownership transfer through qput/qget and join.
It uses Linux clone workers with separate linear memories. See the
[compatibility contract](SPEC.md#direct-thread-host-compatibility-contract)
for the original `thread_spawn` reproducer. Exit 77 and a CI warning
record the missing capability on the original linkers only. Scheduler
failures and unexpected diagnostics are fatal.

### Managed Debian generation test

Run `python3 -B tests/dd/active.py --profile fast` and repeat with
`--profile release` in the [pinned CI image](.github/workflows/direct.yml).
The test needs Debian's CA generator, libcurl 8.14.1-2+deb13u7,
libssl3t64 3.5.10-1~deb13u1 and permission for a disposable stock
child to chroot into its test tree. No system files change. The
`--candidate-only` local option reports the stock test as **NOT RUN**.
CI always requires the full oracle. See [D8](SPEC.md#d8-managed-debian-trust-policy).

The Python supervisor fixture owns a closed inventory and an immutable
staging tree. It checks the configuration, exact bundle and full hash
directory before selecting the Goose path. Unaccounted local policy
or any inconsistency selects `deny-trust` before transport. This models
a deployment contract. The library does not scan or approve live host
policy. Keep the preselected system backend on libcurl.

### Opt-in serial DD connections

[B7](SPEC.md#b7-single-owner-http-persistence) exercises a dedicated
single-realm caller through DD's JSON boundary. It checks egress and
the full active snapshot on each job. [B8](SPEC.md#b8-certificate-deadlines-and-owner-identity) bounds
fixed-length reuse at the earliest expiry across the verified leaf, every
supplied intermediate and all live roots. A valid intermediate chain can
reuse a connection within that window. The caller owns one socket for up to
64 requests and 10 seconds of reuse eligibility. Any failed exchange
retires it without replay. General pooling, multi-realm sharing and
persistent production dispatch are outside this checkpoint.

Run `python3 -B tests/dd/serial.py --profile release` for the consumer
contract. Run `python3 -B tests/dd/persistent.py --profile release --count 48`
with and without `--costs` for the two matched connection policies.
Repeat both tests with `--profile fast`.

### Signed policy and isolated DD worker leases

Run `python3 -B tests/dd/managed.py --profile fast` and repeat with
`--profile release`. The opt-in [D9 queue](SPEC.md#d9-authenticated-publication-and-queue-ownership)
uses the real staged DD slot and worker paths. It authenticates a signed
Debian CA set and per-realm rules against an independently supplied key,
epoch floor and artifact digest. Reuse requires the exact prior successful
receipt for the worker, matching realm, route, target and policy, and
current certificate deadlines. A late cancellation requires the worker to
confirm closure before returning the terminal result. Policy activation
joins the old workers before acknowledging the new head. No worker shares
TLS state.

The fixture uses ephemeral keys and private supervisor input. Production
signer provisioning, authentication of the controller and durable rollback
protection remain open. There is no trusted live publisher installed.
Keep system trust and production traffic on libcurl pending the
[independent review](SECURITY_REVIEW.md) and consumer release gates.

### Policy restart and crash tests

Install `strace` for Linux syscall injection. Run
`python3 -B tests/dd/restart.py --profile fast` and repeat with
`--profile release`. [D10](SPEC.md#d10-generation-transaction-and-threat-model)
exercises a direct AOT state writer in a private temporary directory.
The tests interrupt six write stages and distinguish restart recovery from
replay of an entire disk image. [D21](SPEC.md#d21-independent-policy-and-time-admission) runs a separate
Goose admission client against disposable policy and time processes.
Cold startup, authority outages, replayed replies and lost confirmation
must fail closed. Production rollback protection and reliable time remain open.

The same command checks [activation and fallback](SPEC.md#d10-staged-activation-and-fallback)
through DD’s staged transfer pump, including instance retirement, worker
drain, key rotation, missing time and a lost external acknowledgement.
Only a separately preselected legacy request may use libcurl. Full JS delivery,
live SQL and production control remain open.

The same restart command races [D22 exclusive supervisors](SPEC.md#d22-exclusive-ownership-and-bounded-retirement).
Each launch uses a single-use ticket and a direct Goose watchdog.
Expiry stops the current generation. Only authenticated evidence of
completed retirement can release it. See the [deployment requirements](SECURITY_REVIEW.md#d22-and-d23-release-responsibilities).

[D25 broker recovery](SPEC.md#d25-durable-disposable-broker-recovery)
runs in that same suite. After a broker restart all grants require new
approval above the recorded epoch. An unacknowledged but recorded owner
continues to block takeover. This tests process failure on a single host.

### Restored DD public server

Run `python3 -B tests/dd/lifecycle.py --profile fast` and repeat with
`--profile release`. The [D11 gate](SPEC.md#d11-public-loop-and-admission-boundary)
runs HTTPS workers inside the restored DD poll loop alongside Scriptw
and streaming compression. It tests a scoped loopback relay, failed
startup, saturation, disconnect, timeout, supervisor death and restart
under a new signed policy. The required CI cases use independent SQLite
backups. Add `--stock /absolute/path/to/out/dd_server` to use the pinned
stock server’s live deploy and rollback backups. SQL access remains
offline in the candidate. No public or production deployment is included.

The same test also requires [C34 wire interoperability](SPEC.md#d11-producer-and-receiver-cross-check)
for all five codings. Use `--rounds 20` with the stock binary for the
[matched public workload](SPEC.md#d11-matched-traffic). Outbound TLS
comparisons remain separate.

The same lifecycle command exercises [D12 live compression](SPEC.md#d12-live-compressed-relay).
It streams the restored Scriptw producer over a verified loopback TLS
fixture, checks bounded decoding and partial writes, and resets both
sides under load. Only the staged `/relay-coded` route returns provisional
chunks. The DD JSON adapter continues to require complete validation.

For [B9 paired live traffic](SPEC.md#b9-live-mixed-compression), append
`--mixed-rounds 5` to the release lifecycle command. The same staged
producer serves the Goose and libcurl workers. Use
`python3 -B tests/dd/persistent.py --profile release --count 24` for
matched fixed-length connection reuse. Streaming reuse stays disabled.

Run `python3 -B tests/dd/isolation.py --profile release` for the
[D13 growth and isolation probes](SPEC.md#d13-isolated-restoration-after-growth).
B9 mirrors the two arms across two fresh producer processes and checks
every guest reinitialization against DD's existing retirement limits.

For [D14](SPEC.md#d14-native-scriptw-on-the-restored-https-server),
add `--native-guest` to both isolation and lifecycle commands. This uses
the pinned Linux compiler-generated Scriptw path in the same disposable
server and requires `strace`. CI runs both guest modes on both profiles.
No deployment or consumer setting selects this test path.

For [D15 matched public routes](SPEC.md#d15-matched-public-guest-modes),
combine `--rounds 20 --native-guest` with both `--stock` for the admin
backup and `--native-stock` for the timed native DD executable. The
original backup oracle lacks the embedded native guest. The B9 transport
comparison uses a single shared producer and needs no second DD binary.

The [combined private gate](SPEC.md#d16-combined-private-fixture-gate)
checks exact source objects with `--sources` and runs both interpreted
and native Scriptw against the verified DD HTTPS fixture. CI uses
explicit `--vendored` mode. Neither mode needs production keys.

Use `python3 -uB tests/dd/lifecycle.py --profile release --native-guest --mixed-rounds 5 --trace-mixed`
to [trace paired public producer and HTTPS costs](SPEC.md#b10-native-mixed-trace).
Use the D15 command separately for uninstrumented native stock DD timing.

Run `python3 -uB tests/dd/buffer_bench.py --rounds 6` for the
[B11 bounded reply comparison](SPEC.md#b11-bounded-atomic-response-ownership).
It requires local Git history through the pinned baseline, the release
compiler tools and the stock test dependencies.

The D15 public command also checks
[the gzip representation and per-request CPU](SPEC.md#b12-public-gzip-byte-and-cpu-accounting).
The two encoders use different gzip OS bytes. The staged DD gate checks
the full C34 wire digest and the exact DEFLATE stream independently.

[B13](SPEC.md#b13-record-wait-and-snapshot-costs) splits authenticated
record handling, buffer copies, framing, socket waits and trust reads.
Run `python3 -B tests/dd/persistent.py --profile release --compare-baseline --count 24`
to compare against 002cceb and stock DD/libcurl with identical record sizes.

[B14](SPEC.md#b14-bounded-queued-json-and-wakeups) checks byte-exact
queued DD JSON and lease retirement on overflow. Run
`python3 -B tests/dd/queue_bench.py --profile release --costs --count 12`
to separate serialization from queue submission, publication and wakeup.
Add `--compare-baseline` for paired timings against DD's original encoder.
