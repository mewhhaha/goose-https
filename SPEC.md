# Outbound HTTPS contract and acceptance gates

The target is one socket-independent, pure Goose engine shared by DD and
wtime. The initial supported profile is one outbound HTTP/1.1 exchange over
verified TLS 1.3. Limits and explicit rejections below narrow that profile.
A supported result needs an executed positive test and the corresponding
failure behavior. A missing test is a gap. A passing subset does not certify
a consumer, platform or cryptographic implementation.

## References and observable behavior

- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) §§4.3.4, 5, 7,
  8, 9 and 15 govern identity, fields, routing, content, methods and status.
- [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html) §§2–8 govern
  message syntax, length precedence, transfer coding and truncation.
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) §§4–6 and 7
  govern the handshake, record layer, alerts and key schedule.
- DD at [ca6dff2](https://github.com/mewhhaha/dd/tree/ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae)
  defines the consumer comparison. In
  [transfer_one](https://github.com/mewhhaha/dd/blob/ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae/src/dd_outbound.goose)
  the worker checks host or host and port against newline-separated rules
  before sending, rejects empty rules and userinfo, and disables redirect
  following. [client::send](https://github.com/mewhhaha/dd/blob/ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae/src/platform/http.goose)
  also serves other callers that default to following redirects. Preserve
  that distinction. Compare status, effective URL, repeated final fields,
  binary body, errors and decoding with
  [curl.c](https://github.com/mewhhaha/dd/blob/ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae/host/native/curl.c).
  Decoding removes encoding and length from the worker-facing header list.
  A fallback must be selected before any request bytes are emitted. Never
  replay a failed request automatically or retry without verification.
- [wtime #15](https://github.com/mewhhaha/wtime/issues/15) covers DNS, grants,
  cancellation, trust and HTTP on both WASI hosts. Executing a static binary
  via wtime-aot covers the compiler/runtime interface only.

## Requirement matrix

| ID | Required behavior | Evidence or open gate |
| --- | --- | --- |
| H1 | GET, HEAD and fixed-length POST. Validate host, port, escaped origin-form, CRLF fields and framing ownership before sending. Use the same DNS identity for Host, SNI and verification. | tests/protocol.goose requests and tests/test.py verified POST |
| H2 | Parse arbitrary read splits, 1xx followed by a final status, repeated fields, bodyless HEAD/204/304, fixed length and basic chunked bodies. Preserve binary octets. Treat 4xx as HTTP results. | protocol.goose fragmented and test.py exchanges |
| H3 | Reject bare LF, folded fields, conflicting or duplicate lengths, arithmetic overflow, unsupported transfer coding, invalid chunks, upgrade and incomplete EOF. Never return partial success. | protocol.goose invalid, test.py ambiguous framing and premature EOF |
| H4 | Limit target and individual field lines to 8192 bytes, caller fields and aggregate response metadata to 65536 each, and buffered bodies to 8388608 each. Bound host read batches. | protocol.goose bounds and responses check exact buffered body, target and caller field limits plus oversize lengths, lines and metadata. Process memory comparison remains open |
| T1 | Require a valid chain to explicit DER roots, matching DNS name, current validity, valid handshake and protected data before use. Reject absent or malformed roots before I/O. No verification switch or plaintext retry. | protocol.goose bad_start and test.py ephemeral ECDSA chain, wrong name, unrelated CA, expired and not-yet-valid leaf |
| T2 | Offer HTTP/1.1 only. Accept HTTP/1.1 or absent ALPN. Never expose application bytes before verification. | test.py checks SNI, HTTP/1.1, absent ALPN, TLS 1.3 and fatal alerts. Malformed handshake coverage open |
| T3 | Preserve TLS key share order, bytes and fresh generation. Reject a low-order X25519 peer and invalid GCM tag. | [crypto.goose](tests/crypto.goose) checks [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1), the zero AES-256-GCM vector, all three hybrid layouts against independently regenerated ECDH public values, cookie-only retry, single-share retry, disabled fallback and two fresh starts. These are serialization and primitive checks. Full retry policy and independent cryptographic review remain open |
| T4 | Preserve validated leaf expiry, certificate signatures, signing usage and server EKU, then independently verify the signed TLS transcript. | tests/test.py and tests/dd/compare.py check a valid intermediate chain, missing issuer, wrong EKU and corrupt issuer signature against OpenSSL and DD/libcurl. [certificates.goose](tests/certificates.goose) checks direct leaf trust and expiry, rejects a leaf without digitalSignature and fails altered transcript or signature under the same valid certificate. Synthetic CertificateVerify tests use AOT only |
| D1 | Return redirects unchanged in worker mode and never contact the redirect target. Apply DD egress policy before each allowed connection. | tests/dd/compare.py checks pinned transfer_one denials, host and port rules, wildcard and 302. Full host gate open |
| D2 | Match final URL, headers, body, encoding and method behavior for an explicitly selected DD subset. Keep default transport unchanged. | tests/dd/compare.py checks the staged worker against libcurl for GET, HEAD, POST, redirect and 404. See D3 and D4 for coding parity |
| D5–D7 | Require complete bounded imports, authoritative sources and atomic updates across dispatches. | [Distro and queue checks](tests/dd/distro.py) compare isolated loopback outcomes and retained roots. Active system trust remains on libcurl |
| B6 | Separate cold import and warm use without caching peer decisions. | [Paired measurements](tests/dd/bench.py) count every certificate parse and signature check in a separate build |
| S1 | Support bounded streaming with backpressure, independent of total body size. Count aggregate bytes across all deliveries. | tests/stream.py and stream.goose cover a 65539-byte upload, early 413, held-back responses, aggregate chunk limits, overrun, cancellation and an 8 MiB + 1 byte response. Unknown-length uploads and DD streaming remain open |
| S2 | Stop cancelled operations, prevent late data from restarting them and enforce one host deadline across lookup, connection, TLS and body. | client.goose covers cancellation before first write. tests/dd/compare.py exercises partial-body cancellation and timeout over real TCP with independent poll wakeup. Production slot integration open |
| W1 | Enforce explicit wtime grants and preserve HTTP fields, byte limits and certificate errors at the Goose host boundary. | tests/wtime/check.py runs with both field-accounting modes. Guest dispatch, network integration and Rust comparison remain open |
| P1 | Build direct Wasm with goosew and a standalone native executable with wtime-aot x64. Test fast and optimized builds. Measure cold compilation, output size and representative workloads. | CI runs tests/test.py in both native profiles with compile timings. Node Wasm32/64 are secondary. See [measurements](BENCHMARKS.md) for cold builds and workloads |
| P2 | Bound concurrent transfers and verify cancellation, cleanup, fairness and slot reuse under load. | P4 exercises all 16 DD slots on four clone workers on the shared L21 scheduler. Fairness and WASI gates open |

### P3. DD worker lifecycle

Use DD's slot search, sequence assignment, cancel_transfer and finish_transfer.
Only the controller may reset a cancellation descriptor when assigning a
vacant slot. Hold the slot until completion is collected. Reject overflow
and prevent a stale ID or another realm from cancelling a new transfer.
Run `tests/dd/compare.py` in both profiles. See P4 for the staged pool,
separate startup and queue limits, and shutdown.

The [reproducer](tests/dd/thread_probe.py) runs a typed queue on the
private [goose-linux L21 scheduler](https://github.com/mewhhaha/goose-linux/blob/3d2a742e0afb2fb75d0a230410420bb6f2d08376/SPEC.md).
Its Linux clone workers have separate Wasm memories. This does not
establish shared-memory threading or DD notification-loop correctness.

#### Direct thread host compatibility contract

Test `python3 -B tests/dd/thread_probe.py --profile fast` and repeat with
`--profile release`. All three programs use goosew direct memory64 Wasm and
the standalone, trusted Linux and scheduler-extended wtime-aot x64 linkers. The probe
requires the pinned compilers. Linker status 4 with the specific unsupported
import and signature below on the original linkers yields status 77.
Scheduler link and execution are mandatory even when the originals fail. Other failures are fatal.

| Program | Required outcome | Observed in both profiles |
| --- | --- | --- |
| [control](tests/dd/thread_control.goose) | Single-program hardware_threads() reports positive capacity and prints capacity | Runs on all three linkers |
| [marker](tests/dd/thread_marker.goose) | Declare an unused thread_fn and execute an empty main | Runs on the scheduler linker only |
| [queue](tests/dd/thread_probe.goose) | Start a real worker, deliver slot and owned bytes through a bounded queue, join, observe received | Runs on the scheduler linker only |

The two-line marker needs no HTTP, TLS, network, DD, spawn or queue calls.
Declaring the thread function causes the pinned direct backend to emit the
thread host imports. The first rejected import on the original linkers is
`"goose"::"hardware_threads" () -> i64`. This is a module-link failure
before application code runs. Single-program capacity success cannot establish
availability of this import. To reproduce the marker alone from the repo root
with the verified tools on PATH, run

```sh
goosew tests/dd/thread_marker.goose --target wasm-direct --wasm-memory64 --wasm-max-pages 65535 --no-daemon -O2 -o build/marker.wasm
wtime-aot build/marker.wasm --backend x64 -o build/marker
```

The third linker loads [goose-linux L21](https://github.com/mewhhaha/goose-linux/tree/3d2a742e0afb2fb75d0a230410420bb6f2d08376)
in a fresh build tree. [affinity.py](tests/dd/affinity.py) uses an independent
memory64 import fixture to prevent folding of the single-program expression.
Require rejection of the wrong i32 result signature and successful i64
results for the allowed logical CPU masks. Local runs returned 1, 2 and 5
in both profiles. This measures process affinity, excluding CPU time quotas.
The historical affinity-only linker stopped on
`"goose"::"thread_spawn" (i32, i64, i32, i32) -> i64`. Reproduce it
by running this same command from a clean checkout of [9170a84](https://github.com/mewhhaha/goose-https/tree/9170a8417d3c09fe2e5ea575591e332bc954f185).
The updated private runner must start, deliver the probe packet and join.
Its queues permit at most 65,536 serialized bytes per packet. Treat a
larger application payload as unsupported before queue insertion. Keep
this runner restricted to trusted host code.

A compatible toolchain must resolve every emitted import, or legitimately
eliminate unused imports. Inspect the actual threaded module for
hardware_threads, thread_spawn, thread_wait, qput, qget, qpoll, qlimit
and the worker and packet allocator exports. Require a positive capacity
consistent with the host, actual worker startup and join, bounded typed
queues, owned message transfer without aliasing, and wakeup on completion.
A constant stub for the first failure is insufficient. Other imports have
no individual link or runtime result yet. Even when the probe succeeds,
exercise DD's complete queue, realm isolation, cancellation, slot lifecycle
and clean shutdown with its notification mechanism before claiming parity.

### P4. Full DD worker startup and queues

The shared [goose-linux L21 runner](https://github.com/mewhhaha/goose-linux/tree/3d2a742e0afb2fb75d0a230410420bb6f2d08376)
accepts a 262,144-byte packed startup snapshot. Ordinary queue packets
remain capped at 65,536 bytes. The compiled DD worker captured 156,171
bytes in both profiles at [2ff41ea](https://github.com/mewhhaha/goose-https/tree/2ff41ea73d826207d7927d67f47991ac834d5073).
That revision reproduces the previous L13 limit. The current fixture
uses unchanged L21 bindings on the pinned wtime source with no local
startup edits. Require queue and worker execution on this private path
even when the standalone linker lacks worker imports.

**Minimal reproducer.** The P3 command also runs
[thread_size.goose](tests/dd/thread_size.goose). Capture a global byte
vector at spawn, overwrite it in the owner and require a byte-identical
echo before join. The pinned direct compiler adds eight bytes. Require
startup at packed sizes 65,536, 65,537, 156,171 and 262,144. Check ordinary
queue delivery at 65,536 and refusal of larger messages. Require startup
failure at 262,145 with the expected exit code and diagnostic.

**Worker contract.** Stage DD's real transfer_worker, submit_transfer,
cancel_transfer, finish_transfer and stop_transfers including its qlimit,
thread_spawn, qput, qget and thread_wait calls. Keep this host on validated
`goose-coded` only. It never uses the libcurl IPC channel concurrently.
The single-worker fallback and 8 MiB gates remain separate. The supervisor
owns one eventfd per slot and a coalescing completion eventfd. Bind
http_cancel_set and dd_notify to these handles. Each transfer already
closes its own socket. The test controller substitutes for the DD JS event
loop. Workers use distinct Linux clone PIDs and isolated Wasm memories.

One staged change precedes DD's asserting completion qput. Replace JSON
above 61,440 bytes with a bounded error, reserving 4 KiB for serialization
metadata. This avoids aborting the worker or replaying an already completed
request. The shared queue still admits only 65,536 packed bytes. Delivering
larger DD results requires a reviewed bounded transfer protocol with
ownership, cancellation and cleanup. Reject oversize submissions before
dispatch. Preserve the slot count and next ID on refusal.

Require four simultaneous TLS connections, a full 16-slot set in two
realms, admission refusal until results are collected, cancellation before
connect and on a stalled response, stale and wrong-realm IDs, certificate
rejection, deadline expiry, bounded Zstandard result rejection, successful
chunked Brotli and reuse after errors. Check all worker descriptor counts
when idle, correlate each completion to its realm, count wakeups and drain
the last pending result on shutdown. Require all four workers gone on
successful exit. Live DNS, JS dispatch,
shared-memory concurrency, crash recovery and sustained load remain open.

## Separate opt-in HTTP transport for DD

The standalone host may explicitly enable HTTP endpoints for a separate
static route list. The default DD adapter admits HTTPS only. The host checks
the worker grant and selects a dedicated socket for each hop. A TLS failure
never selects HTTP. HTTP has no confidentiality or peer authentication.

For these one-shot requests the HTTP encoder accepts DNS names, dotted IPv4
and bracketed IPv6. It omits port 80 from Host and sends Connection: close.
The shared decoder also accepts HTTP/1.0 responses and bounded bodies ending
at orderly EOF. Reject incomplete fixed-length or chunked bodies, HTTP/1.0
transfer coding, timeouts and read errors. Keep the same metadata limits,
content decoders, deadlines and cancellation handling. The
[protocol tests](tests/protocol.goose) cover the opt-in framing and preserve
the stricter HTTPS defaults.

## Exclusions and review

HTTP/2, HTTP/1.0, IP identities, IDNA conversion, proxies, connection pooling,
close-delimited bodies, chunk extensions, nonempty trailers, arbitrary methods,
automatic redirect following, content decoding outside D3/D4, system root discovery and
public Web PKI interoperability are outside the HTTPS profile. Callers must
reject or preselect a compatible transport when these are required.

Before any traffic switch require independent review of certificate and
hostname validation, cryptographic primitives, entropy, side channels, error
paths and dependency updates. Also require negative interoperability tests,
fuzzing, resource and concurrency measurements, parity through actual consumer
entry points, a tested fallback and an explicit deployment decision. Local
success against one TLS stack is only interoperability evidence.

## Opt-in DD loopback acceptance

The smaller target here is a trusted, single-threaded Linux x64 worker in
a test build, with one active transfer per worker. Keep the pinned
`transfer_one` and `allowed_destination`. Supply the peer's loopback port
through trusted host configuration. The request supplies the logical HTTPS
authority for policy, Host, SNI and certificate verification. Never send
that authority to an external resolver in this test. Never grant the
trusted runner's socket imports to untrusted Wasm.

| ID | Required behavior | Evidence or gap |
| --- | --- | --- |
| L1 | Connect only after policy, request and root validation. Check the real TCP listener for no connections on denials. Check TLS identity, redirects, response framing, binary output and error classes at the JSON boundary. | tests/dd/compare.py with peer.py listening on 127.0.0.1 |
| L2 | Use one monotonic deadline over connection, handshake and body. Wake blocked I/O on cancellation. Close the owned socket exactly once, including failed connect and stalled reads. Exercise both direct profiles. | integrations/dd/tcp.goose, compare.py stalled handshake, refused connection, partial-body timeout and independent cancel fd. Production slots open |
| F1 | Select the established adapter before dispatch for rollback or when the caller requires other decoding or system trust. Policy applies to both. Reject unknown modes. No replay on a handshake, HTTP, I/O or decoding failure. Verify the old path with the same local peer. | tests/dd/compare.py observes per-process legacy dispatch counts and rejects extra connections, including after failures. It verifies timeout and cancel errors through the selected fallback. Production switch and default trust-store success remain open |
| B1 | Match request, listener, CA, TLS version, HTTP version, body and connection lifetime. Measure fresh processes separately from repeated transfers in persistent processes. Validate every result. Disclose remaining differences and unsupported reuse. | tests/dd/bench.py in both profiles. See BENCHMARKS.md for the matched cold and warm results. TLS pooling excluded |

Use [goose-linux L2–L4](https://github.com/mewhhaha/goose-linux/blob/3d2a742e0afb2fb75d0a230410420bb6f2d08376/SPEC.md)
for nonblocking connect, SO_ERROR, bounded borrowed reads and writes, poll,
negative errno and descriptor ownership. The trusted runner is built with
the pinned wtime source. Avoid a second syscall layer here.

### D3. Bounded content decoding at the worker boundary

The private [goose-codecs C14–C17 snapshot](https://github.com/mewhhaha/goose-codecs/tree/012edfff58c2eda1e311004977ad879ee9cda534)
provides the readers. The DD host owns negotiation and draining. Verify its unchanged source digests
before building. The standalone TLS and framing APIs return representation
bytes. Only the opt-in DD adapter decodes them. The host can explicitly
advertise the D4 offer in `goose-coded` mode. Keep the identity request
for the ordinary `goose` worker and B2, handling a supported coding returned
anyway. Require at most one coding. Support D4 and one [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)
gzip member or [RFC 1950](https://www.rfc-editor.org/rfc/rfc1950) zlib framing
for HTTP deflate. Reject raw DEFLATE, extra bytes and unsupported codings.
HEAD, 204 and 304 skip body decoding.

Limit compressed and decoded data independently to 8 MiB each. Drain pending
input before another socket read, checking cancellation and the same deadline
between 4 KiB output batches. No externally visible plaintext until the
entire framed body, applicable integrity checks and decoder finish succeed.
Only then mark the DD result decoded so next_header removes Content-Encoding
and Content-Length. Discard provisional output on any failure and never
retry. Keep system trust, other codings and unsupported requests on a
compatible transport chosen before dispatch.

Run `tests/dd/compare.py` in both profiles. [coding.py](tests/dd/coding.py)
generates gzip and zlib independently, checks fixed and chunked 258,000-byte
decoded bodies across TLS records against DD/libcurl and the selected
fallback, then tests the 8 MiB boundary, checksum corruption, trailing data,
duplicate codings, truncation, timeout and cancellation. The DD JSON API
still buffers complete output. Memory overhead of concurrent maximum-size
jobs and preemption inside synchronous codec calls remain unverified.

The tested rollback gate is separate from deploying a rollback mechanism.
Keep system trust on the existing transport. Production still requires an
independent security review and the outstanding consumer gates above.

### B2. TCP_NODELAY controls and timing boundaries

Use the same B1 transaction with the client setting left untouched, forced
off, and forced on. Read back TCP_NODELAY on each connected endpoint before
the HTTP request, including the fixture server. Keep server NODELAY enabled
throughout. Reject missing or mismatched observations. Report paired cold
and persistent process timings, including the intervals before TCP accept,
through TLS handshake, through request receipt, through response and peer
close, and up to controller completion. These are elapsed intervals shared
by the two peers. They cannot isolate the cost of a cryptographic primitive.

The pinned goose-linux and wtime sources currently lack a NODELAY operation.
Scope the probe to temporary trusted benchmark builds. Do not change worker
defaults or maintain an independent TCP implementation. Replace the probe
with the reviewed goose-linux socket API when available. Require negative
errno on failure, explicit bool set and verified readback on new client
and accepted sockets, and keep the protocol layer independent of descriptors.

### B3. Repeatable TLS and buffer attribution

Extend B2 with separate instrumented AOT clients. Measure trust file access,
root parsing, connection construction, ClientHello (including KEM keygen,
ECDH key generation and fallback), shared secret, certificate path and
CertificateVerify, AEAD seal/open and record/body allocation plus copy.
Count copied record bytes, body append operations and resulting bytes.
Observe worker page faults and resident high water after warmup. Report
overlap and measurement limits. In a separate executable compare read and
parse against copying an identical pool and compare fresh body growth
against a cleared scratch buffer. Check identical bytes, alternate order,
and keep these objects out of live exchanges. Never log key data. Compare end-to-end
timings with instrumentation disabled against DD/libcurl on B2's fixture.

An optimization must preserve the offered groups, wire values, fresh
per-connection entropy and verification. Check known answers and negative
certificates, then compare with the unchanged algorithm under the same AOT
profile. Use `--compare-shares` with 24 rounds to cycle each ordering of
the upstream, single calculation, local return and libcurl arms once.
Time production-style exchanges separately from instrumented builds.
No cross-request trust, keys, session or live connection cache.
Pooling needs a separate contract for egress reauthorization, ownership,
trust rotation, cancellation, expiry and fallback. Independent security and
side-channel review remain prerequisites for production.

### B4. Separate chain and CertificateVerify work

Run the B3 direct builds with `--costs`. On the single-leaf P-256 fixture
require exactly one issuer signature verification and one TLS 1.3
CertificateVerify per transaction. Count key extractions and duplicate
expiry parses. Time leaf and issuer parsing, whole-path checks, both
signatures, curve setup, signature decoding, point and scalar validation,
scalar preparation, generator and peer multiplication and final conversion.
Check each inner span against its enclosing verification and keep the
libcurl comparator and B3 controls. Use no timers inside arithmetic loops.

Preserve all existing trust checks. Limit reuse to immutable data within
the same exchange. No retained verifier results, shared mutable curve
cache, alternative primitives or weaker acceptance on errors. Keep the
protocol independent of any future accelerated backend and require
independent cryptographic review before deployment.

Run both direct profiles with
`python3 -B tests/dd/bench.py --nodelay on --costs --compare-verification --count 6`. Each of the six client orders appears
once. Reverse only the verifier optimization in a third disposable build.
Keep the same trust patch, ClientHello, worker, server and socket settings.
Require one chain signature, one CertificateVerify and two public-key
extractions in the optimized client. Check that the old extra expiry parse
disappears and count every call to X.509 parse, including trust setup.
Compare end-to-end latency with the same command without `--costs`.

The fresh-root benchmark counts 8 parses in the `reparse` control and 3 in
the current implementation after removing the expiry parse, duplicate
candidate parses, redundant leaf re-parse and multi-pass root scan (1 CA
import plus 2 handshake parses: peer leaf and single-hop root; historical B4
controls without leaf retention and single-hop lookup counted 6). When the
active accelerated P-256 Shamir verifier handles `ca` and `cv` signatures,
`ca_checks`, `cv_checks`, `chain_sig` and `cert_verify` remain populated
while the legacy split `generator_mul` and `peer_mul` timing fields are
unavailable (recorded as 0 rather than measured zero-cost sub-operations).
Count issuer lookup separately from materializing the selected issuer. For T4, preserve the
complete candidate list and prefer matching key identifiers without
reordering either group. Compare exact subject and key identifier bytes
after their hashes. [certificates.goose](tests/certificates.goose) expects
indices 1, 3, 0, 4 with a matching identifier and 0, 1, 3, 4 without
one. Index 2 has an unrelated subject. Test the raw digest entry point
too, including a short digest and a signature over different content.


### D4. Four content codings and preselected rollback

DD's pinned libcurl sets CURLOPT_ACCEPT_ENCODING to the empty string.
[reference.py](tests/dd/reference.py) requires exactly one offer of
`deflate, gzip, br, zstd` and independent decoding of Brotli, Zstandard
and stacked `gzip, br`. [stock.py](tests/dd/stock.py) generates fixtures
using version-checked Brotli 1.1.0 and Zstandard 1.5.7. These are test
dependencies only. The candidate gate requires fixed and chunked parity,
the D3 limits, nonpublication on corruption, cancellation and a verified
pre-dispatch fallback for stacked codings.

[coding.py](tests/dd/coding.py) runs the staged DD worker in both profiles.
`goose-coded` sends exactly the stock offer. No caller-supplied override
is permitted. Accept a single [RFC 7932](https://www.rfc-editor.org/rfc/rfc7932)
Brotli stream or [RFC 8878](https://www.rfc-editor.org/rfc/rfc8878)
Zstandard frame in addition to D3. Reject concatenation, dictionary IDs
and Zstandard windows over 8 MiB. Verify the Zstandard checksum when present.
Brotli has no content checksum. TLS record authentication remains mandatory.

Exercise empty bodies, multi-record payloads, declared wire overflow,
8 MiB and 8 MiB + 1 output (including unknown Zstandard size), trailing
bytes, truncation and a damaged Zstandard checksum. Withhold the final
HTTP chunk for cancellation and timeout. Assert that the only result is
an error. Compare both fixed and chunked successes including header
filtering to DD. Require one legacy dispatch for a host selecting `decode`
before a stacked POST, zero for an unexpected stack on Goose, and no
second connection. This is a host choice. The client cannot predict an
arbitrary server response. Keep system trust on the established path.

### D5. Explicit Linux CA snapshot

**Scope.** Only the trusted test supervisor selects `goose-bundle` and
grants a dedicated directory. Apply DD policy first. Open the fixed leaf
`ca-certificates.crt` with the unchanged [goose-linux L8 file API](https://github.com/mewhhaha/goose-linux/blob/3d2a742e0afb2fb75d0a230410420bb6f2d08376/src/linux/file.goose).
Require a regular file, no final symlink, a read-only handle, exact size
through EOF and closed descriptors. Require a trusted local directory
and atomic replacement of immutable files. Same-size in-place mutation,
filesystem stalls and provenance of the directory are outside this probe.
Blocking reads and parsing happen before the transport deadline. Do not
perform this work on a production event loop.

**Acceptance.** Reject empty input, more than 1 MiB, over 512 PEM blocks
or any DER object larger than 64 KiB. Require plain CERTIFICATE boundaries,
canonical Base64 lines up to 64 characters, LF or CRLF, and only empty
lines between blocks. The final newline is optional. Never skip an entry.
Require complete DER parsing and the existing issuer checks on every CA
with the real clock and server usage. These include basic constraints,
keyCertSign when key usage is present and critical extensions. Hand off
only the complete validated set. Verify the selected path again during
TLS, including path length, validity, signatures, EKU and DNS identity.
Never retry via libcurl on error. Do not discover roots, consult environment
variables, merge with system policy or change `system`.

**Required evidence.** [bundle.py](tests/dd/bundle.py) runs inside both
direct worker comparisons. Require invalid input to produce exactly a
trust error, no TCP and no legacy dispatch. Exercise a missing leaf,
internal and external symlinks, FIFO, directory, malformed and partial
bundles, a leaf as anchor, wrong CA usage, expired CA, count and size
bounds, multiple roots, atomic replacement between workers and system
isolation. Compare direct leaf and intermediate success to stock DD.
Reject wrong host, missing issuer, bad signature, expired, future and
wrong EKU leaves. With the same CA key and subject, pathLenConstraint=0
must accept the direct leaf and reject the intermediate on both paths.

**Scope boundary.** D5 explicit trust rejects expired entries before
connecting, even if another valid issuer is present. D6 is the separate
installed-snapshot policy for distribution bundles.

**Remaining gate.** Require a reviewed supervisor contract for the
authoritative enabled and distrusted anchors, expiry semantics, permissions,
clock, refresh and revocation. Compare it against the configured system
libcurl on independently controlled valid and rejected chains. Keep
system trust on libcurl until those checks and independent TLS review pass.

### D6. Installed Linux CA bundle policy

The short-term gate is parity with the pinned DD/libcurl 8.14.1 adapter
on an externally provisioned, read-only CA file. The supervisor must
select the dedicated directory and `goose-installed` before dispatch.
This is an opt-in test path. Keep D5 explicit snapshots strict, DER roots
explicit, and the system mode on libcurl. Automatic discovery and policy
merging would duplicate the long-term supervisor's responsibility for
authenticated updates, local overrides, distrust and revocation.

* Preserve the complete sequence of supplied certificates including
  expired roots. Do not delete, refresh or substitute anchors. Preserve
  the D5 parser, file and aggregate bounds. Reject unparseable or
  unsupported entries atomically, including expired entries with invalid
  CA constraints, signing usage, server EKU or critical extensions.
  Reject not-yet-valid roots. An unrelated future CA is outside the
  supported profile. No request input may choose a file or policy.
* Enforce root time on the selected path using the existing TLS verifier
  and the real clock. The root may be expired at import, but an expired
  root must never validate a connection. Keep all leaf, intermediate,
  signature, path length, hostname, usage and handshake checks in force.
  For a provisioned root the trust decision comes from the supervisor.
  Only admit self-issued anchors with RSA keys of at least 2048 bits
  and PKCS#1 labels or uncompressed NIST P-256/P-384/P-521 keys with ECDSA.
  Check RSA key format and signature length, or EC point and signature
  encoding. Unknown key and signature labels fail closed. The only
  historical label admitted is sha1WithRSAEncryption with NULL parameters
  on an RSA anchor, present on 24 of the pinned roots. A self-signature
  supplies no proof. Never use SHA-1 to verify a child or a TLS signature.
  D6 does not add crypto algorithms or change the TLS verifier.
* [anchors.py](tests/dd/anchors.py) generates two keys with the same CA
  subject, a current child of an expired signer, and a renewal using the
  original key. OpenSSL must identify expiration at depth 1 and validate
  the same child against the renewal. [reference.py](tests/dd/reference.py)
  checks both orderings, missing and expired signers, renewal, legacy
  anchor with modern child signature, expired leaves and incorrect EKU.
  A rejecting peer must receive no HTTP request.
* Run the staged worker against the same bytes and compare complete DD
  results or rejection to the reference. Require ordered DER equality
  on all 148 pinned Debian anchors, reject the private fixture against
  the original package, then exercise the same matrix with the packaged
  roots and the generated fixtures together. Keep them in disposable
  files only. A missing pin cannot establish compatibility.

**Reproduction.** Run `python3 -B tests/dd/compare.py --profile fast`
and `python3 -B tests/dd/distro.py --profile fast`, then repeat both with
`--profile release`. CI requires both commands and fails on a missing
or changed package. [distro.py](tests/dd/distro.py) verifies the version
and SHA-256 of 148 sorted Mozilla files from Debian
`ca-certificates=20250419+deb13u1` (222,073 bytes). Python decodes each
PEM independently for byte comparison. OpenSSL classifies expiry at the
real clock. The 2026-12-16 run included expired Baltimore CyberTrust Root
and Entrust Root Certification Authority entries. The test only reads
package files. It never changes the system store or contacts a public
server. The assembled fixture excludes local overrides and distro enable
or disable configuration. Success does not establish active system trust.

### B5. Installed trust performance

Historical baseline at `b10e2e4`, superseded by B6. Both arms use the identical D6 package
plus one generated CA in a single PEM file, checking a new TLS path on
each exchange. Disable stock CA caching and keep the Goose loader on
every exchange. Keep matched TCP_NODELAY, cold and persistent processes,
3-byte and 64 KiB responses. Measure stage times separately. Count
149 loader parses, 149 root-pool parses and the five other parses of
the B4 candidate, preserving both signature checks. Require both direct
profiles in CI. See [measurements](BENCHMARKS.md#installed-ca-file-b5).

### D7. Worker-owned trust generations

**Worker contract.** Apply DD policy before resolving a source. The trusted
supervisor chooses exactly one dispatch policy, fixed for a worker's life.

1. Keep system trust, unsupported configurations and rollback on preselected
   libcurl. Never infer permission to use it from a failed candidate request.
2. An explicit DER source, strict D5 directory or installed D6 directory
   overrides distribution discovery. Do not merge. A missing or invalid
   explicit source cannot fall through to a distribution file.
3. With no override, support only a configured Debian layout
   (`/etc/ssl/certs/ca-certificates.crt`) or extracted RHEL PEM layout
   (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`) under D6. The
   fixture substitutes a private prefix for `/etc` and grants only the
   selected leaf directory. This tests layout selection, not RHEL policy.
   Never probe alternates, read environment overrides or follow leaf links.
   Unknown configurations reject unless the supervisor already chose stock.

Open the selected immutable file once per dispatch, including queued work
when a worker starts it. The successful open fixes the generation, even
if a rename happens during the read. Require atomic rename within the same
trusted directory. Directory replacement, in-place edits, network filesystems
and mutation by untrusted writers are unsupported. Compare all bounded bytes,
source identity and policy. Never use timestamps or a hash alone. Enforce
the aggregate import time window on hits, including clock rollback. Leave
every selected-path check to the unchanged verifier on **every** exchange.

Keep one immutable parsed pool per isolated serial worker. Build replacements
privately, publish in one assignment after complete validation and give
each TLS client its own copy. Do not hold a descriptor between requests.
Allow at most D5's 1 MiB of logical source bytes and 512 DER entries plus
16 bytes of pool metadata per unique entry per generation. Count duplicate
blocks before pool deduplication. Budget separately for the pending read,
replacement, TLS copy, parser scratch and allocator capacity. Failure to
open, read, close or validate invalidates the worker's selection and rejects
before TCP. Neither a stale pool nor an automatic retry is permitted.
Already acquired exchanges may complete with their earlier generation.
This is per-open consistency, not simultaneous global revocation.

**Required evidence.** Run [distro.py](tests/dd/distro.py) as in D6.
It includes [rotation.py](tests/dd/rotation.py) and a separate
[clock-window probe](tests/dd/roots.goose) without altering TLS time.
Both direct profiles must compare decisions to
fresh stock handles against the pinned D6 package plus isolated authorities.
Exercise layout isolation, precedence, equal-size same-mtime replacement,
old and new connections in flight, malformed and missing replacements,
recovery, rejected paths, no replay and descriptor cleanup in P4. Count
actual certificate parses on warm dispatches. Independent assessment in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains mandatory.

### B6. Cold and reused trust

Supersede the historical B5 parse counts. Measure identical D6 files,
workload, verification, socket options and full handshakes in new processes
and long-lived workers. Give stock its normal CA cache opportunity and
retain a forced-reload comparison. Neither TLS session nor connection reuse
is permitted. Record cold import and warm recheck separately in instrumented
runs. Require one parse per supplied root on import and zero import parses
on a hit, in addition to the two B4 path and peer parses (peer leaf and
single-hop root; historical B6 controls counted five) and both signature
checks. Time uninstrumented transfers separately. Report the limitations
of a local single-chain benchmark and the stock cache's refresh semantics.
See [B6 results and commands](BENCHMARKS.md#reused-worker-trust-b6).

### D8. Managed Debian trust policy

Short term, test the actual Debian generator and libcurl defaults in
disposable Linux filesystems. Long term, the supervisor must authenticate
and publish a complete immutable system policy. A parser for the concatenated
PEM alone cannot establish this. Debian libcurl may also use the OpenSSL
hashed directory. Keep the ordinary system mode on stock.

* Restrict the candidate to a managed Debian 13 generation with the pinned
  Mozilla inventory, explicit package additions, an ordered nonempty
  ca-certificates.conf and no unaccounted local configuration. Each
  package path appears once. A leading `!` excludes the named file.
  No implied distrust of a key present in a different enabled file.
  Require exact agreement between enabled bytes in order, the generated
  CA file, per-certificate links and numbered subject-hash links. Reject
  ambiguous entries and mixed generations. Keep the D6 restrictions.
* Build a fresh private generation with Debian update-ca-certificates.
  Confirm that enabled, disabled, untrusted, removed and restored
  authorities have the expected result with DD's own libcurl handle.
  Use its compiled CAINFO and CAPATH defaults in an isolated filesystem
  without changing the host. Include the stale-hash case and policy
  denial. Never dispatch on an invalid generation. Use fresh handles
  when testing updates because retained stock caches may defer removal.
* The trusted provisioning fixture can select a D7 generation only after
  these checks. An unsupported system (local overrides, p11-kit, other
  layouts, unverified inventory or policy) needs preselected stock or
  refusal. No retry, environment-based override or weakening of checks.
  Active host discovery, distro-wide coverage and independent review
  remain open. CI requires both direct profiles and a pinned Debian image.

### B7. Single-owner HTTP persistence

Measure warm DD calls with fresh TLS and with an already authenticated
HTTP/1.1 connection as two separate matched workloads. Require equal
connection counts, HTTP bytes and verification policies within each pair.
Never skip signatures for a new TLS connection. No resumption, automatic
retry, shared pool or cross-authority or cross-policy reuse. Test closure,
trust removal, time limits, cancellation, framing errors and cleanup.
Only explicitly scoped single-owner hosts may opt in. Keep real DD
production workers on their existing path until ownership, invalidation,
security and operational gates have independent evidence.

**Scope.** Only the [serial DD host](tests/dd/dd_serial.goose) enables
a lease for a single fixed realm, route and ruleset. Each job still goes
through the staged transfer_one and allowed_destination. The stage changes
the signature to pass a worker-local client and lease to dispatch. No global
live TLS state. The ordinary worker, queue, wtime and streaming APIs remain
one exchange per connection. Never share this owner between users or grants.

* Require unchanged D7 installed trust on every dispatch, exact logical
  hostname and port, fixed loopback route, no pending socket event and no
  partial TLS input. Deny reuse on clock rollback, after the verified leaf
  or any previously live anchor expires, at 10 seconds monotonic age or
  after 64 requests. These are dispatch limits. Reap an idle socket on
  the next job or owner shutdown. The verifier provides leaf expiry only.
  B7 initially restricted persistence to a single certificate issued directly by a root.
  B8 below supersedes that restriction for bounded intermediate chains.
* Accept only a completed HTTP/1.1 fixed-length 200 response for reuse.
  Retire after HEAD, interim, chunked or encoded responses, explicit
  connection options, upgrade headers, closure, errors or cancellation.
  Discard on a trust or route change before sending any application data.
  Failure during an attempted exchange is terminal. Never retry a POST.
  Wipe TLS state at retirement. No TLS session tickets or early data.
* [serial.py](tests/dd/serial.py) exercises the actual DD JSON boundary,
  denial, changed hostname, rotation, invalid updates, intermediate chains,
  short or ambiguous replies, explicit close, unsolicited data, timeout,
  cancellation, clock and use limits and clean shutdown. Run with
  `--profile fast` and `--profile release`. [persistent.py](tests/dd/persistent.py)
  runs the paired lower-level transfer comparison on both profiles.
  Check exact requests, responses, SNI, negotiated suite, no resumption,
  socket counts and connection counts. Repeat with `--costs` and require
  one issuer and one CertificateVerify signature check per new connection.
  A subsequent request on that same connection has no new handshake.

### B8. Certificate deadlines and owner identity

Extend B7 only when every presented intermediate can be bounded. After a
verified handshake compute the minimum expiry of the verified leaf and
all additional peer certificates, including unused certificates. If a
persistent DD dispatch cannot bound the peer deadline, fail before
sending HTTP. At dispatch intersect that bound with the
earliest live root expiry, signed policy validity and existing ten-second
monotonic age. Never renew the interval on use. Preserve the verified
clock floor. A peer reaching its deadline must require a fresh handshake.
An unrelated anchor or extra certificate may retire an otherwise usable
connection early. No TLS, X.509 or primitive source changes.

Require the actual serial DD host to reuse an intermediate chain while
valid and retire it across a real intermediate expiry with the same leaf,
key and root. OpenSSL must independently confirm the issuer failure at
depth one. Stock DD must reject that chain too. Retain B7 cancellation,
framing and shutdown tests. Keep the opt-in queue gate separate.

### D9. Authenticated publication and queue ownership

Require a supervisor-provisioned verification key outside the writable
policy generation, authenticated current generation and content identity,
bounded immutable publication, real-time checks, rollback rejection and
no stale fallback. Bind every eligible lease to one worker, realm, exact
origin, physical route, target and policy identity. Recheck the assignment
and policy at dispatch, including queued requests. Require completion
ownership, cancellation, shutdown and multi-realm tests on the staged DD
queue before enabling this path even for loopback. The [Linux transport
reference](https://github.com/mewhhaha/goose-linux/tree/7543abcd297d0093eff5662efeab771ab8558db4)
uses generation-tagged handles and one outstanding packet per lane.
Its tests do not establish any HTTPS behavior. Deployment requires a real
trusted publisher, protected key provisioning, durable rollback protection,
authenticated controller, operational revocation policy and independent
review. Keep system trust on stock.

#### D9 publication contract

The [supervisor fixture](tests/dd/managed.py) exercises a closed Debian
13 inventory checked under D8. The signer is outside the deployment tree.
Only sign a freshly built, immutable D8 generation after checking the
complete inventory, bundle, hash directory and applicable local policy.
Reject an unsupported host before selection. The signed policy contains
the enabled CA bytes, never private keys. Each worker receives one trusted
directory grant. The publisher atomically renames the complete regular file
to `managed.bin` in that directory. The publication limit is 1 MiB total,
including metadata, with D5 certificate and count bounds.

The v1 wire format is exact. All integers except the first byte are
signed little-endian 64-bit integers. No padding or unsigned trailers.

| Field | Contract |
| --- | --- |
| Signature | One unsigned length byte (8–72) followed by a DER P-256 ECDSA signature over the entire remaining body using SHA-256 |
| Audience | Eight bytes `DDCAv01\n` including LF, dedicated to the managed DD outbound host |
| Epoch | Positive, unique per signing domain, strictly increasing on activation |
| Window | Positive Unix seconds, inclusive start and exclusive end, at most 86,400 seconds |
| Table | Count 1–16, followed by strictly increasing positive realm IDs, each followed by its rule length and exact DD rule bytes |
| Rules | 1–4096 bytes per realm, LF-terminated DNS host and explicit decimal port lines. No wildcards. Require byte equality to controller rules and normal DD destination approval |
| Roots | All remaining bytes form the complete D6 PEM bundle. No partial acceptance |

**Independent inputs.** Provision the uncompressed 65-byte P-256
verification key through trusted process startup, separately from the
file grant. The controller must receive the current epoch and SHA-256
of the exact signed file over an authenticated channel independent of
the store. It must have an independently protected, durable minimum epoch
on restart. No key, digest, generation, realm, physical route or policy
comes from HTTP or guest JSON. Use a dedicated signer per environment.
Production key custody, provisioning, durable high-water state, reliable
time and controller authentication are **pending**. Test argv and the
private parent pipe model those boundaries with disposable keys. Never
infer a trusted pin from the untrusted file or enable this mode on an
unmanaged system. This fixture is not a deployment mechanism.

**Activation.** Pause admission, drain or cancel and collect outstanding
work, durably commit the new head and file, then admit the new generation.
Refuse updates with active slots, below the startup floor or at or below
the current epoch. At each accepted advance, stop and join the previous
four workers, verify the queue is drained, clear receipts and start new
workers lazily. No old socket survives the activation acknowledgement.
The controller accepts an assignment, never a proof of validity. Each worker
checks the signed artifact before dispatch. Failure rejects that job and retires the connection. Recover by restoring the
exact committed file or authorizing a higher epoch. No automatic downgrade
or stock retry. Missing startup prerequisites cannot start a transfer.
Key rotation requires drained workers and a new authenticated startup.

[publication.goose](integrations/dd/publication.goose) reopens the
artifact every time. Only exact bytes, signer, authorized head and valid
time window permit reusing a verified snapshot. Recheck realm and rules
on hits. The staged controller serializes head changes. A concurrent
file replacement before activation can cause denial, never selection of
the wrong generation. Recheck validity before writes of HTTP data after
a slow handshake or a partial send. Retire conservatively when the peer
deadline cannot be bounded. A request already sent cannot be recalled.
Bound idle reuse at dispatch. An idle socket can remain open until the
next job, a publication barrier or shutdown. An elapsed idle deadline
alone does not wake a parked worker. Production needs a trusted revocation
channel to initiate the barrier and a bounded drain deadline.

#### D9 queue acceptance

[stage.py](tests/dd/stage.py) instruments the pinned DD queue in the
build tree only. Preserve its 16 slots, four workers, ACL, JSON handling,
qput, notifications, cancellation and join. Add the trusted head, realm,
transfer ID and four receipt IDs to each bounded task. Each worker owns
one local client and socket, never passed through the queue. It may reuse
only if the task carries the exact previous successful receipt for that
lane, with identical realm, rule bytes, head, worker-local trust generation,
logical host, port, origin-form target including query and loopback route.
B7/B8 limits apply. Reject stale slot IDs. A queued request submitted before
its predecessor is collected cannot reuse that connection. A late cancel
suppresses delivery and grants no receipt. A worker with a live lease
waits for a matching positive or negative transfer ID on its own one-entry
[decision queue](tests/dd/managed_queue.goose). On cancellation it must
confirm retirement before the controller frees the slot and returns the
terminal result. This holds at most one undecided lease per worker. Cancel
outstanding work before shutdown, drain terminal results through the same
decision protocol, retire all leases, then join. The fixture
limits requests to 57,344 bytes plus 4,096 rule bytes, results to 61,440
bytes and test cancellation commands to one-byte IDs. It does not extend
the 65,536-byte Linux queue or implement the separate Linux socket lanes.

Run `python3 -B tests/dd/managed.py --profile fast`, then repeat with
`--profile release`. Hold three workers through TCP accept to force
specific reuse and rejection decisions on the fourth. Test actual
same-lane reuse, realm and target changes, unsigned rules, denied egress,
queued, active and late cancellation, stale cancellation IDs, no receipts,
all four workers through a policy change and CA removal, wrong signer,
digest, missing key or floor, stale, malformed, expired and future policies,
expiry mid-handshake, restoration and a saturated shutdown with three
uncollected leases, one active transfer and twelve queued tasks. Check
for unexpected TCP or HTTP, descriptor counts and joined workers. Compare the controlled enabled and removed roots with stock DD.
D8 independently exercises stock CAINFO and CAPATH in a pinned image.

### D10. Activation and the DD event loop

[Stage](tests/dd/stage.py) the pinned transfer branch of DD's
`dd_isolates.goose` alongside the D9 workers. Preserve `qpoll`, instance
lookup, transfer accounting and the delivery call. Limit the fixture to
one completion per command and interpose the D9 receipt check before
freeing the slot. Stage the instance invalidation from `js_abort`. A late
response after invalidation must generate neither a delivery nor a reuse
receipt. Require closure before slot reuse and prove another realm still
works. Run this as part of both D9 profiles, including policy rotation and
saturated shutdown. The [fixture](tests/dd/pump.goose) supplies a bounded
instance table and records delivery in place of the ES packet queue.
It never recycles an instance ID. The complete event loop, JS execution,
realm allocation, real supervisor and deployment remain open gates.

The next transaction must drain workers before changing generation state,
verify the entire signed policy and independent key assignment, and
synchronize the record and directory before admitting any work. Require
failures at restart, partial writes, unavailable time and key rotation.
Keep the generation directory outside the worker grant. An independent
monotonic commitment is required to reject hostile rollback of all local
state. Crash consistency alone cannot supply that commitment.

The [goose-linux server loop](https://github.com/mewhhaha/goose-linux/blob/3d2a742e0afb2fb75d0a230410420bb6f2d08376/integration/event_loop.py)
and [goose-codecs integration](https://github.com/mewhhaha/goose-codecs/tree/012edfff58c2eda1e311004977ad879ee9cda534/integration)
cover restored routing and incremental responses separately. Their staged
Scriptw path omits the JS transfer pump. At a combined activation barrier
stop admission, keep servicing completion notifications through both
pumps until transfers and fetches drain, then join and switch the head.
A restored route cannot authorize a trust generation. Combined server
routing, live SQL and this outbound path are unverified together.

#### D10 generation transaction and threat model

Run `python3 -B tests/dd/restart.py --profile fast` and repeat with
`--profile release`. CI requires both. The [Goose authority](integrations/dd/generation.goose)
runs as a separate direct AOT process. Its only directory grant is an
independently initialized disposable generation directory. Never bootstrap
from a missing state file or the policy being activated. The serialized
supervisor supplies an exclusive local directory lock, the independent
current commitment, authorized next signer, epoch and exact signed digest,
an admission realm and ACL, a reliable time sample and the candidate bytes.
These are public values. Signing keys stay outside both grants. No key
change may be authorized solely by a candidate file.

The exact 121-byte `current` record is `DDSTv01\n`, a positive little-endian
i64 epoch, 32-byte SHA-256 of the signed artifact, 65-byte uncompressed
P-256 public key and positive little-endian i64 UTC seconds floor. Require
equality with the independently supplied current commitment. Permit higher
epochs or restart of the identical epoch, key and digest, always with a
nondecreasing time floor. Independently check signature, window, rules,
realm and complete PEM admission through the D9 verifier before replacement.
Changing the signer requires a higher epoch and fresh process startup.
The fixture uses a 30-second sample freshness bound. The sample must be
positive, no later than local UTC, and no earlier than the committed floor
or previous submission in that controller. Recheck in each worker and
before HTTP writes. Never supply fixture time to the certificate verifier.
This is an admission freshness policy, not proof of a reliable clock.
Production needs an authenticated time source across reboots and a way
to revoke outstanding work on loss of reliable time.

On a trusted local Linux filesystem with one writer, create a fresh
exclusive `pending`, write all bytes, fsync and close, rename it over
`current` in the same directory and fsync that directory. Treat any
failure or missing acknowledgement as indeterminate. Refuse admission
until the independent authority confirms the exact committed head.
Revalidate before starting workers. Never promote a leftover temporary
file or pick the highest locally observed epoch. Reconciliation requires
independently confirmed data. The state record, published artifact and
external authority are separate resources. Only admission is gated as
one transaction. An interruption may leave work unavailable.

[Fault tests](tests/dd/restart.py) kill an instrumented writer after
creation, 48-byte partial write, complete write, file sync and close,
rename and directory sync before acknowledgement. Restart each time
through the uninstrumented binary. Check state bytes, mismatched
commitments, recovery, refusal of stale keys or epochs and rejection of
missing, truncated, oversized or corrupted records. Require failure on
an unusable pending path, bad signature, invalid CA, bad ACL and missing,
stale, regressed or future time. SIGKILL exercises **process crashes**.
A power failure before directory sync can expose either head depending
on the filesystem. Media faults and power-loss behavior are untested.

**Hostile rollback.** Assume the policy store can be replayed or corrupted.
Assume trusted executable, launcher, private input and exclusive state
directory during a transaction. Restore an older disk image between
processes and require rejection against the retained external commitment.
As a negative control, also restore that commitment and observe the old
signed head pass offline. Neither signatures nor fsync distinguish this
from a valid restart. The raw writer negative control models the authority in
parent memory. D21 exercises separate peers for live admission. Production requires a separately authenticated monotonic
service or protected hardware outside the rollback domain, including
recovery, key revocation and last-authorized time. Advisory locking does
not defend against malicious concurrent writers. No production anchor,
reliable clock service or operational signer is installed by these tests.

#### D10 staged activation and fallback

The same restart command runs `live_cases` with the real DD transfer
pump branch. [Supervisor](tests/dd/restart.py) models a serialized
authenticated control plane with an independent assignment. A second
local publisher must fail to acquire its advisory directory lock. The
writer inherits the lock. The managed process gets only the separate
publication grant, with no state or key directory access granted.
On each activation shut admission, cancel and collect existing work,
join the old workers, publish the immutable signed file, commit the
generation, confirm the external head, then start a fresh controller.
An interruption between steps can deny service. No automatic restart
on an older head. An unconfirmed advance blocks admission even if the
local rename succeeded. Resolve with an externally retained proposal
and a fresh verification. Never take a key from the new file.

Require two parked successes and two mid-POST workers across three
realms. Reject an in-place advance with those slots, verify joined
workers and closed peers at rotation, then deliver new work. Require
same-head restart, refusal of missing time at activation, invalid time
at submission, stale epoch, lost external acknowledgement and altered
artifact. Rotate signers at a higher epoch, remove one realm, retain a
different realm and reject a fresh higher epoch signed by the old key
against the new independently authorized signer. A controller that
re-authorizes a compromised key is outside this model. On known loss
of reliable time during an outstanding POST, the supervisor must trigger
the drain. The fixture injects this event. Autonomous detection, bounded
revocation latency and removal of old keys from the operational trust
service are unverified.

**Fallback** is a separate operator choice before dispatch where legacy
policy permits it. Test DD's original libcurl path with explicit fixture
trust, one transfer on success, zero on denied egress and a terminal
error if the legacy endpoint is unavailable. Managed mode has no legacy
bridge. Deny on policy, clock or state failure. Do not retry after a
partial POST, worker cancellation, response truncation, or a restart.
A request already on the wire may have committed remotely. No exactly-once
delivery or rollback of remote effects is implied. The system trust default
and independent D8 oracle remain unchanged.

### D11. Restored server activation

Require the D10 restart command on Linux x64 with `strace` syscall
injection available. Run the unmodified state writer with `EIO` on
the first fsync and separately on the second. Assert the traced names,
system call order, failure and no acknowledgement. A file sync failure
must precede rename. A directory sync failure leaves a visible new
record matching neither an old commitment nor a confirmed transaction.
Require independent reconciliation and a new successful sync. Missing
injection support fails the gate. This exercises kernel error returns,
without simulating physical media or a power outage.

The server checkpoint must compose the shared Linux restored-route
fixture and codecs scheduler with D9 transfers. Require an admission
barrier on supervisor loss as well as planned replacement. Stop ingress,
retire or cancel old work, collect bounded messages and join all owners
before opening the next generation. Test queued work, backpressure,
disconnected clients, stalled peers and deadlines. A restored database
is never authority for a new trust policy. No automatic replay.

#### D11 public loop and admission boundary

Run `python3 -B tests/dd/lifecycle.py --profile fast` and repeat with
`--profile release`. CI requires both. Use Debian 13 x64 with
`/usr/bin/python3` linked to the tested SQLite 3.46.1 source ID. The
[builder](tests/dd/server_build.py) verifies [shared snapshots](vendor/server/README.md)
before staging the pinned DD and Scriptw sources. Only the trusted host
and build-time linker use the large sparse memory and instruction limits
from the Linux build. Guest limits stay unchanged. All candidate execution
uses direct Wasm64 and the native wtime-aot backend.

The required CI input is a pair of independent SQLite Online Backups made
from DD's own schema, active lookup and real Scriptw source. For the
additional stock admin handoff run each profile with
`--stock /absolute/path/to/out/dd_server`. Require the L26 Debian binary
SHA-256 `38ab9ebcaff9c8696d4026b0a59167ed4518f2dcd498faa689808e5cb3a86179`.
The [stock fixture](vendor/server/linux/integration/test_handoff.py)
deploys two public versions and a private route over loopback, confirms
the live public result, takes an isolated backup, invokes admin rollback
and takes a second backup. Never run the native builder for the candidate.
CI without this binary does not establish the stock admin handoff.

D10 commits a new signed epoch even for a rollback to an older Scriptw
deployment. The private launcher also pins the exact expected backup
digest independently of the writable store. Require the generation,
signed authorization, live supervisor and route image to pass before
listening. Read only the validated bytes. Reject a different, otherwise
valid backup. Production must durably bind this deployment decision to
the external authority. Fixture process arguments and ephemeral launch
state do not provide that service.

Use DD's restored public lookup, request parser, poll loop, connection
pool, Scriptw suspend and resume, lane-owned compression, D9 transfer
queue, completion branch and joined shutdown in one server. A fixture-only
`POST /relay` on the public `fixture` worker maps to realm 7, a fixed
loopback TLS endpoint, explicit DD egress rules and an identity POST.
The route intercepts after public lookup. Normal Scriptw requests still
execute their restored program. This does not implement a general guest
fetch API. Streaming is limited to a single nonpersistent downstream
request with 1–40,960 input bytes, a 200 identity upstream response and
the 8 MiB framing cap. Do not forward arbitrary fields. Deny new relay work on
loss of the supervisor or expiry of the 30-second trusted time sample.
A new launch supplies fresh time. The D9 JSON result limit remains intact.

| Requirement | Evidence in [lifecycle.py](tests/dd/lifecycle.py) |
| --- | --- |
| Admission | Refuse a mismatched image and loss of control during startup before readiness. Private and unknown hosts produce 404 and no outbound connection |
| Incremental delivery | Read a verified prefix before the peer sends the tail. Run the restored gzip guest concurrently. Require exact binary content for another 384 KiB, a failed oversized length and no terminator for malformed framing |
| Ownership | Match transfer ID, slot, worker and tagged socket. Each of four workers may offer one part up to 49,152 bytes. Return credit only after the public write drains or cancellation is signalled. Require the actual encoded frame to fit 65,536 bytes |
| Expiry and disconnect | Include queue time in the monotonic deadline. Require an upstream stall to truncate the stream. Reset a backpressured client and require upstream closure and continued service |
| Drain | Fill all 16 transfers, reject the seventeenth, block a gzip writer and kill the sole control-link owner. Require four upstream closures, no extra connection, no queued replay, terminal slot accounting, zero pins, joined transfer, Scriptw and codec workers, and no live public connections |
| Replacement | Withhold activation confirmation, refuse the prior generation, then confirm independently and restore the older deployment under a new key. Only a new explicit request may reach the peer |

These cases use a control-link owner separate from the test coordinator.
They do not prove recovery after physical machine failure or loss of the
external authority. The staged public loop omits live SQL, the private
admin listener, full JS delivery, unrelated DD services and arbitrary
destinations. Production activation, reliable time refresh, performance
under representative load and independent review remain open.

#### D11 matched traffic

Append `--rounds 20` to the release lifecycle command with `--stock`.
The [paired driver](tests/dd/route_bench.py) deploys the identical
`first-version` Scriptw source to a second stock process and uses the
restored rollback deployment in the candidate. Compare persistent servers
with fresh loopback HTTP/1.1 connections. Each POST sends the same
32 KiB seeded binary input. Require eight copies back and check the coding
and all 262,144 decoded bytes. Alternate arm order on each round, discard
two warmup rounds per arm and mode, and time connect through the last
response byte. Decompression and comparison are outside the timer. One
round at two clients includes two requests. Report per-request latency,
including queuing. Guest and input digests are printed by the driver.

A historical pre-L28 Linux x64 run at a four-CPU quota produced these values in ms.
The stock helper used its default JS idle policy. Use D15 for matched guest modes.
Each cell gives the median and nearest-rank p95. No release threshold or
production throughput inference is implied.

| Clients | Coding | Requests per arm | Stock DD | Staged public loop |
| --- | --- | ---: | ---: | ---: |
| 1 | identity | 20 | 77.29 / 252.70 | 402.76 / 421.09 |
| 1 | gzip | 20 | 90.60 / 222.01 | 423.93 / 459.99 |
| 2 | identity | 40 | 150.71 / 327.49 | 785.86 / 816.68 |
| 2 | gzip | 40 | 151.74 / 325.21 | 797.26 / 851.14 |

These requests exercise common restored Scriptw traffic. Stock DD has no
D11 relay. To isolate outbound HTTPS use
`python3 -B tests/dd/persistent.py --profile release --count 24`. The B7
driver measured 64 KiB medians of 38.36 ms Goose and 2.52 ms libcurl
with fresh connections, and 8.25 ms Goose and 0.57 ms libcurl on a
reused connection. Both arms check the same CA file, TCP_NODELAY and
response contract. B7 excludes D11 activation and public routing. Keep
both performance gates open. Profile the common guest scheduler and
copy costs independently of the outstanding TLS signature work.

#### D11 producer and receiver cross-check

Both lifecycle profiles require [the C34 contract](https://github.com/mewhhaha/goose-codecs/blob/f888640cc37c3d1329e48c67365748f47a99962e/HTTPS_PRODUCER.md).
[The pinned manifest](tests/dd/c34.json) comes from that independent
producer using Linux `70e3f7c` and has SHA-256
`f9e9906c1029b1414eea2eaf90296f533bd44f9e4917bddac6c76ac7b26dce31`.
Reproduce with its documented `integration/https_producer.py` command.
Only the manifest is retained here. Do not regenerate it from the HTTPS
candidate. Its Linux and guest identifiers describe the oracle. D11 uses
the distinct restored guest and host specified above.

[Capture](tests/dd/wire.py) the actual restored server's complete HTTP/1.1
wire bytes for stream, bulk and broken routes under identity, gzip, deflate,
Brotli and Zstandard. Enforce 320 KiB per capture and require all 15
independent SHA-256 values. Send those unchanged bytes through a separate
verified TLS fixture to the staged DD outbound worker. Check the entire
result against libcurl and the independent decoded digest for all ten
complete responses. Require an incomplete-response error on every broken
stream, without releasing a prefix. These are bounded offline captures.
The live D11 relay only accepts identity. No simultaneous compressed
cross-socket flow control or production proxy claim follows.

### D12 live compressed relay

Run `python3 -B tests/dd/lifecycle.py --profile fast` and repeat with
`--profile release`. D11 still checks the atomic DD JSON result and its
independent libcurl comparator. [D12](tests/dd/live.py) connects the
restored Scriptw producer to the same DD server's four HTTPS workers
through a local TLS 1.3 fixture. The fixture terminates TLS and selects
one fixed route and one offered encoding per case. For bulk it forwards
the actual 32 KiB POST data. For the GET routes it consumes the checked
three-byte POST and sends a GET. This translation is test-only. The
producer's original HTTP response, including the chunk framing, goes
straight into TLS. No manifest body, capture file or decoded substitute
is used as input.

The test-only `POST /relay-coded` requires D11's realm, signed grant,
route, trust and policy. It offers DD's `deflate, gzip, br, zstd` and
permits identity. It sends only a 200 chunked binary body downstream.
No response fields are proxied. These chunks are **provisional** until
the final zero chunk. A caller needing atomic output must use the DD
JSON path. A late error closes the stream and cannot recall a prefix.
No retry, keep-alive, redirect, stacked decoding or fallback after
dispatch is allowed. The original identity endpoint rejects gzip.

| Requirement | Required observation |
| --- | --- |
| Interoperability | All 15 live wires hash to the pinned C34 manifest, each at most 320 KiB. Ten complete decoded bodies match C34. Five broken streams expose at most the exact expected prefix and fail without a terminator. D11 compares the same ten digests and full JSON against native libcurl |
| Backpressure | During normal forwarding the TLS fixture reads at most 8,192 bytes before completing its write. Stop the origin mid-frame after 16 KiB and require decoded data before continuing. Constrain both client receive windows and the server send buffer. Require actual positive short writes, producer write waits and correct slow reads |
| Receiver credit | A decoder yields after reaching 28 KiB with at most 4 KiB more output per call. Retain its compressed input cursor and cumulative output count across credits. No more TLS reads or decoding until the owner drains or cancels the single outstanding part. Check the 32 KiB plaintext, 64 KiB packet and separate 8 MiB wire and decoded limits |
| Failure | Reject unknown, duplicate and stacked codings. Fail a bad gzip checksum after several credits. Require exactly 8 MiB to succeed and 8 MiB plus one byte to truncate. Fail both simultaneous gzip and deflate consumers by reset. Observe TLS closure before cancelling the associated producer sockets. Also reset the upstream mid-frame and require downstream truncation. Check producer cancellation counts and continued public service |
| Generation barrier | Kill the control owner with one live coded pair, three identity peers and twelve queued requests including six coded. Require all seven coded slots revoked, both blocked producers cancelled, no terminal success, joined owners, no extra connection or queued replay. Check the deployed value through the coded endpoint before and after signed replacement |

The trusted time sample is refreshed only by reactivation through the
existing supervisor between groups of cases. The private fixture owns
the TLS endpoint and its paired producer socket. A general reverse proxy,
guest-visible streaming fetch API, live SQL, production authority, real
power-loss recovery and [independent review](SECURITY_REVIEW.md) remain
open. No production behavior or crypto implementation changes here.

#### D12 request pressure

The public POST must fit 40,960 bytes before admission. DD buffers this
bounded input and sends it as one fixed-length request. Arbitrary duplex
or incremental guest uploads remain unsupported. Reject one byte more
before opening TCP. For two maximum-size POSTs, use a 2 KiB receive
buffer request on the TLS listener and a 4 KiB sender buffer request via
the shared trusted Linux host. These are socket options, not hard bounds
on kernel allocation. Leave the receiver paused. On the first transfer
read every request byte after the pause and return a valid gzip reply.
On the second, reset the downstream connection and require the matching
slot eventfd to signal before resuming peer reads. Require less than a
complete POST and no repeated connection.

Both tagged completions must report a real positive short write while
sending application records. Only the cancelled one may have an unsent
suffix. The probe never splits a write in software or counts EAGAIN as
progress. The small sender setting is confined to the staged maximum-size
probe. B9 uses the ordinary verified TCP settings.

#### D12 drain timing

On control loss invalidate all public handles immediately, even while a
Scriptw fetch owns the connection. Resume pending writes and timers with
cancellation. Discard pre-stream completion on an already closed socket.
Keep DD's normal slot epilogue and codec release. Require the timed stream
to lose its second chunk and both saturated old-generation producers to
lose their live handles **before** their own deadlines. Require zero active
owners at exit. The controller reports kill-to-join wall time separately.
In one local release run the server joined in 69 ms. The previous code
left both writers suspended until their 3,500 ms job deadlines. The
logical revocation checks are mandatory. Elapsed time is diagnostic.

### B9 live mixed compression

Run these commands in the pinned D11 environment. CI sets
`--mixed-rounds 1` on both profiles for correctness. A single round
does not establish a performance trend.

```sh
python3 -B tests/dd/lifecycle.py --profile release --mixed-rounds 5
python3 -B tests/dd/persistent.py --profile release --count 24
```

[The paired driver](tests/dd/mixed_bench.py) reactivates the restored
deployment under the same supervisor. It times the common DD transfer
boundary after request construction. One arm is the direct-AOT Goose
worker and the other is the pinned DD libcurl 8.14.1 adapter. Each uses
one persistent process. Neither has a stock counterpart for the public
relay route itself. Keep the D12 public lifecycle checks separate.

- Use the same Scriptw producer instance, 32 KiB POST bytes, field set,
  target, DD compression offer and one TLS 1.3 handshake per request.
  Require SNI, ALPN, X25519 at the fixture, AES-256-GCM, TCP_NODELAY,
  hostname and the same ephemeral CA (DER for Goose and PEM for curl).
  Disable tickets, curl session caching, curl default CA directory and
  curl CA caching. Re-read the fixture root each time.
- The TLS fixture streams the actual chunked HTTP response in 8 KiB
  writes plus a final short write. Check the C34 wire and decoded hashes,
  200 status, effective URL, all ordered response fields and 256 KiB body.
  A second connection or extra result fails. The producer sends
  `Connection: close`, so both mixed arms use fresh connections.
- Rotate the five codings each round. Alternate first arm per coding
  and drop one warmup pair per coding. Time request submission through
  final receipt on identical local pipes. The first interval ends at
  receipt of the entire POST by the TLS fixture. The second ends at the
  last response write and the third covers remaining result delivery.
  Transport and decoding overlap production. These wall times cannot
  isolate the CPU cost of the decoder.
- In the staged producer measure each lane's guest turn, initialization,
  setup, first fetch, resumptions and time suspended awaiting host
  replies. Require a timing record per request, including warmups.
  Measure snapshot restoration decisions without changing them.
  Both arms use the same instrumented host. The host itself uses direct
  Wasm64 and wtime-aot. Its Scriptw guest executes in the shared stage's
  isolated interpreter with the standard reset checks.
- Use B7 for matched fresh and reused fixed-length HTTPS. Neither mixed
  streaming nor D12 relay traffic opts into socket reuse. Keep both
  comparisons independent of performance claims about production DD.

#### B9 observations before L28 (72c9b49)

One Linux x64 run with a four-CPU quota and stock DD admin backups
produced the following latency in milliseconds. B9 includes a live
producer, fresh TLS and a 256 KiB decoded body. B7 uses a different
fixed-length payload and the same pinned Debian bundle in both arms.
Each cell is median / nearest-rank p95. These small samples are diagnostic.

| Workload | Measured per arm | Goose | libcurl |
| --- | ---: | ---: | ---: |
| B9 equal mix | 50 | 451.63 / 484.59 | 413.62 / 454.94 |
| B9 identity | 10 | 443.63 / 572.60 | 408.45 / 410.62 |
| B9 gzip | 10 | 458.76 / 480.22 | 427.02 / 503.77 |
| B9 deflate | 10 | 462.02 / 479.94 | 432.83 / 464.95 |
| B9 br | 10 | 445.30 / 495.19 | 409.95 / 430.36 |
| B9 zstd | 10 | 445.79 / 484.59 | 412.97 / 435.72 |
| B7 fresh 64 KiB | 24 | 36.51 / 40.08 | 2.32 / 2.78 |
| B7 reused 64 KiB | 24 | 7.63 / 8.80 | 0.61 / 0.92 |

Across 100 measured guest turns, median time was 412.62 ms. All 100
turned down snapshot restoration because the flat memory size differed
from the saved image. Every turn ran `dd_init` (221.21 ms median).
Other setup took 21.06 ms, first fetch 21.94 ms, active resumption
134.73 ms and published waits 11.58 ms. Medians need not add up.
Initialization is the largest measured shared non-crypto cost. It does
not explain the whole difference between the two clients. The request
through TLS phase alone measured 31.49 ms for Goose and 2.58 ms for
libcurl. No verification or snapshot guard was removed.

### D13 isolated restoration after growth

Run `python3 -B tests/dd/isolation.py --profile fast` and repeat with
`release`. Both are required in CI alongside D11, D12 and B9. Use the
[shared L28 guard](vendor/server/linux/integration/restore_dense.goose)
from Linux 70e3f7c only for the pinned compiler-owned guest. Keep the
live JS heap option off. Require successful globals reset, a saved image
with positive remaining fuel, one private flat I32 memory and consistent
page, view and accounting bounds. A failed reset, bad size, expired turn,
negative resume or guest error discards the Store before another request.
Never retry a completed fetch. Preserve DD's 64-turn and 16,384-value
continuation retirement rules. This does not authorize shrinking arbitrary
guest memory or sharing snapshots between owners.

[The separate probe](tests/dd/isolation.py) runs the restored public
loop with two SQLite deployments. It corrupts size accounting once,
requires reinitialization, poisons discarded words and checks every word
after four real regrowths. Require distinct bulk echoes and a JS counter
starting at zero each time. Inject a late encoder result at a recycled
socket index and require rejection by handle. Park a slow stream, switch
realms on the second lane, reset the stream and wait for its cancellation
before the next fetch. Check the lane, module, retirement and initialization
sequence and worker joins. No fault injection runs in timed traffic.

B9 now starts two restored replicas in succession. Reverse the arm at
each position on replica two, discard a warmup pair per coding on each
replica, then require identical coding, initialization and continuation
counts at every position. Five rounds give 50 measured requests per arm.
Check each initialization against the previous retirement decision.

In one release run with pinned stock admin backups the 100 measured
turns restored after growth 100 times. Each turn added 1,197 continuation
values. Each fourteenth hit 16,758 and retired the Store. All eight
measured initializations followed these retirements, four per client.
The earlier single-replica 110-turn diagnostic had seven such boundaries.
Keep that safety limit. Guest median fell to 182.13 ms, with 139.25 ms
in active resumes, 22.03 ms in fetch and 12.11 ms waiting. Mixed medians
were 224.47 ms Goose and 182.86 ms libcurl. These are noisy local
observations with different run orders from the pre-L28 baseline.
Next evaluate the shared compiler-generated native guest on the same
wire contract. Neither staged result qualifies production trust or
guest isolation without independent review.

### D14 native Scriptw on the restored HTTPS server

Run in the D11 environment with strace and the verified project tools.

```sh
python3 -B tests/dd/isolation.py --profile release --native-guest
python3 -B tests/dd/lifecycle.py --profile release --native-guest --mixed-rounds 5
```

Repeat both on fast. CI requires both profiles with one mixed round per
replica. Pass the D11 stock binary via `--stock` to use real deploy and
rollback backups locally. Keep D13's interpreted guest as a separate
control. The [native builder](tests/dd/native_guest.py) uses the shared
[Linux and codecs sources](vendor/server/README.md). Linux c07e97c
selects the native event driver for ordinary serving. The pinned 71cf57c
adds the ninth command slot for restored startup validation. Only the
eight asynchronous slots receive interrupt addresses. C37 selects the
existing DD encoding workers. No listener, encoder or SQL implementation
is replaced by an HTTP transcript.

- Require the signed D11 startup barrier, D12 live relay, simultaneous
  cancellation, partial POSTs, invalid content, restart and drain on the
  same static host. No fallback to an interpreted guest on failure.
  Stage transport modules in a separate package and use the 25-argument
  supervisor entry. Keep native fault mode off and normal guest limits.
  Require the shared build trace and ELF audit. The host and private
  linker use direct goosew Wasm64 at -O0 or -O2 and the pinned wtime-aot
  bootstrap. The native guest driver uses the shared x64 linker mode on
  both profiles. Restrict the private resolver to this trusted fixture.
- Require D13's two realms, distinct request echoes, JS counter, stale
  encoder handle, cancelled turn retirement, six native opens and six
  closes. In the separate fault build, report an impossible saved size
  once and demand retirement. On four subsequent growths poison every
  tail word, verify zeros after the driver's successful MADV_DONTNEED
  and require the original protection change. Preserve the native
  exception and live fiber checks. No fault injection in benchmarks.
- Use B9's identical workloads, TLS verification, mirrored order, warmup,
  hashes, headers, fresh connections and timer boundaries. Require
  balanced native handles, a successful restore and positive saved
  budget for every measured turn. Keep DD's existing 1,024-turn native
  limit and the common continuation guard. B9 never reaches 1,024.
  D15 checks retirement separately. Long-duration resource safety is open.

#### Matched release observations

Local x64, four-CPU quota, pinned stock DD admin backups, five rounds per
replica. Each row has 50 requests per client across the same five codings.
Times in ms. The two guest modes ran separately on a shared host.

| Guest | Goose median / p95 | libcurl median / p95 | Guest median | Active resumes | Suspended | Measured init calls |
|---|---:|---:|---:|---:|---:|---:|
| L28 interpreted | 224.47 / 428.39 | 182.86 / 501.22 | 182.13 | 139.25 | 12.11 | 8 |
| L33 native | 53.46 / 61.76 | 14.02 / 28.35 | 10.20 | 0.99 | 8.80 | 0 |

Each native replica initialized during warmup. All 100 measured native
restores succeeded. The cold traced native server build was 17.14 s
with cached source archives, 25,298,542 Wasm and 64,900,632 ELF bytes.
Guest speed benefits both clients. Goose still spent 30.00 ms through
TLS and POST receipt versus 2.10 ms for libcurl. The corresponding
producer-through-send medians were 11.19 and 11.00 ms. This interval
includes waits for coding, reads and writes. Identity had a 20.93 ms
remaining reply median for Goose versus 0.48 ms for libcurl. Separate
record processing, framing, copies and IPC before attributing that cost.
These are staged results only.

No evidence here qualifies general untrusted native modules, live SQL,
guest-visible streaming fetch, production multi-tenant scheduling, system
trust policy, authenticated deployment authority, protected monotonic
state or reliable time. Real filesystem power-loss recovery and independent
review of TLS, the native resolver, memory isolation and rollback remain
required. Keep existing consumer defaults and the pre-dispatch fallback.

### D15 matched public guest modes

D13/D14 isolation now fills the lane after cancellation with short,
counter-checked requests through the exact 64-turn interpreter or
1,024-turn native limit. Require no extra initialization before the
limit, then one new initialization on the next request. Recheck the
other realm without retiring its Store. CI requires both modes in
each profile, including the earlier cancellation and dirty-tail probes.

For optional D11 public timing use two distinct stock binaries. The
original Debian L26 admin oracle was built with DD_BUILD_NATIVE_GUEST=0.
Requiring native execution with it returned HTTP 400 on deployment with
`Host: Scriptw native execution unavailable`. Comparing that interpreter
with a native staged server would confound the result. Keep the exact
admin oracle for backups. For timed native requests require a second
hash-checked server built from the same unmodified DD source.

Build in an isolated Debian 13 directory from the D11 DD archive
`ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae`, archive SHA-256
`abc1b96ae7ce0fb84e089784c224b0df8a245bd7c0c85ed899104c989a560f67`.
Use GCC 14.2.0, pkg-config, SQLite 3.46.1, libcurl 8.14.1, OpenSSL
3.5.7, Brotli 1.1.0, Zstandard 1.5.7 and zlib 1.3.1 development files.
Set GOOSEW to the absolute goosew v2026.6-2 Linux x64 binary (SHA-256
`ff1c2c8854fac062aad1005911e7b74198b1ce471d68cd40823cda22379fad75`).
Use DD's build.sh with an empty toolchain directory and unset WTIME_AOT
so its own checks pin Scriptw cb96273, wtime b7bbde58 and bootstrap
v0.14.0. This stock C host is a separate test oracle only.

```sh
GOOSEW_DAEMON=0 DD_BUILD_NATIVE_GUEST=1 CC=gcc DD_FAST=0 ./build.sh server
echo '66bd5d60e745894054f29821fa8703803c3e8af39f1d7f07f248a19c0edfb619  out/dd_server' | sha256sum -c -
```

Back in the HTTPS checkout with the normal candidate tools on PATH run

```sh
python3 -B tests/dd/lifecycle.py --profile release --native-guest \
  --stock /path/to/L26/out/dd_server --native-stock /path/to/native/out/dd_server --rounds 20
```

For the interpreted control omit both native flags. Keep the same
one-thread Scriptw execution setting, 3,500 ms script deadline, disabled
response memoization and zero idle retention on each side. Set stock
DD_SCRIPTW_NATIVE to required for native and 0 for interpreter. Require
equal encoded sizes and decoded bytes. Run B9 separately to exclude
per-turn guest timing from these measurements. No public timing runs in
CI without both stock binaries. A missing or different native oracle
must fail the requested native comparison.

One native-to-native public run on the four-CPU Linux x64 host gave
these median / p95 request times in ms, after two warmup rounds.
Both implementations sent 262,144 identity bytes or 262,284 gzip bytes.

| Clients | Coding | Requests per arm | Stock DD | Restored DD stage |
|---|---|---:|---:|---:|
| 1 | identity | 20 | 2.86 / 3.34 | 1.76 / 2.07 |
| 1 | gzip | 20 | 10.60 / 19.01 | 21.91 / 23.83 |
| 2 | identity | 40 | 3.78 / 4.26 | 2.78 / 3.40 |
| 2 | gzip | 40 | 11.67 / 12.36 | 23.42 / 26.14 |

Stock serves additional functions. These timings do not imply a general
speed advantage or measure outbound TLS. The repeatable gzip difference
merits splitting encoder CPU from queue and socket waits using the shared
codecs fixture before changing compression or backpressure settings.

### D16 combined private fixture gate

Run with read-only access to local Git repositories containing the
[exact pins](vendor/server/README.md). No checkout of a moving branch is
needed. The three paths are the Linux, codecs and SQLite repositories.

```sh
for profile in fast release; do
  python3 -B tests/dd/combined.py --profile "$profile" \
    --sources ../goose-linux ../goose-codecs ../goose-sqlite || exit 1
done
```

Require every selected source blob at its specified commit to match
byte for byte, including the trusted runner, codec modules and read-only
SQLite inputs. Missing objects, changed files, unexpected extra inputs,
unverified tools, disabled assertions, timeouts and child test failures
are fatal. CI explicitly uses `--vendored` instead of `--sources` because
its token cannot read the sibling repositories. That mode checks file
membership and SHA-256 manifests only. It provides no Git comparison.
Both modes require interpreted and compiler-generated guest isolation,
the restored server lifecycle and one mirrored mixed round in the
selected direct profile. Neither mode counts a stock server comparison
or external review as passed.

Use the Linux pre-fork immutable native templates and generation-specific
command stamps. Keep cold validation and guest instances private. Native
disconnect handling follows the supervisor's pre-stream drain branch.
Use the shared codec operation serial and require slot, connection,
handle and serial to match before consuming a pending credit. On a
recycled index inject a stale handle with a current serial and a current
handle with a stale serial. Require both to be discarded, then verify
the actual encoded result, all joins and zero outstanding operations.

This composition retains the signed shutdown-before-admission barrier.
The sibling C41 concurrent listener handoff is a separate experiment.
It cannot authorize overlap between HTTPS trust generations. The SQLite
selection remains the tested read-only deployment snapshot. Live SQL,
trusted time, independent monotonic publication, physical power loss
and independent TLS and native review remain open.

### B10 native mixed trace

Run B9 with `--native-guest --mixed-rounds 5 --trace-mixed`. Add the D11
`--stock` path for backups when available. The D16 native gate requires
one traced round in each profile. Require all ten Scriptw turns and
nine encoder operations per coded transfer (zero for identity), both
signature checks, the expected parse and key copy counts, all B9 wire
hashes, normalized headers, fresh handshakes and terminal outcomes.
Missing or unmatched phase events fail the diagnostic. Never use this
serial correlation method for concurrent clients.

Each arm uses the D15 bulk route on the same restored server. Measure
encoder process CPU with Linux CLOCK_PROCESS_CPUTIME_ID inside each
encode_work call, including framing. Use monotonic clocks across forked
lanes for the matching queue spans. These include scheduling and
marshalling. The Scriptw span also includes dispatch setup. Track the
time parked for a socket write and the subset in event waits. Those
spans can overlap producer work. Separate peer-observed handshake and
remaining POST from server and remaining response time in both arms.
For Goose also measure socket calls, poll, handshake processing including
request sealing, authentication of protected records including handshake,
parser copies, content decoding and final result transfer. Nested clocks
overlap. Never sum these medians. Instrument only disposable builds.
No libcurl or stock DD internals are instrumented.

The trace is a diagnostic with extra clock and logging overhead. Run D15
separately for uninstrumented public comparisons. Preserve the existing
producer, framing, flow control and verification even if shared codec or
signature work dominates. Investigate the memory cost of duplicate full
bodies separately at the 8 MiB limit.

Three release runs on Linux x64 with D16 inputs and stock backups gave
the following ranges of run medians. Each included 50 measured requests
per arm, ten per coding. Times are milliseconds.

| Observation | Goose | libcurl |
|---|---:|---:|
| Full mix | 52.70–55.48 | 13.15–13.87 |
| Mix through handshake | 29.27–29.62 | 1.93–2.21 |
| Public gzip encoder CPU | 17.52–17.83 | 17.03–17.15 |
| Gzip queue to encoder | 1.17–1.29 | 1.12–1.31 |
| Gzip completion to owner | 0.71–0.76 | 0.51–0.71 |
| Gzip socket park | 0.009 | 0.008 |

For Goose gzip the chain took 9.80–10.04, CertificateVerify 9.62–9.88,
record opening 22.00–23.83, polling 4.22–4.55, socket I/O 0.15–0.20
and content handling 0.76–0.84. The final copy took 0.040–0.043.
These are observations on a local workload, with no latency threshold
or implication of production approval.

### D17 generation completion ownership

Use the C42 pairing of codecs `a832c8e` with Linux `1acbd1d` in D16.
Bind DD's own notify and completion descriptor calls in the disposable
stage. Keep the single reactor as the sole drainer. Each Scriptw,
encoder and HTTPS result enters its bounded queue before signalling.
The supervisor passes only the 16 cancellation counters. The independent
D9 standalone supervisor tests retain their original notification ABI.

At each successful activation, read Linux fdinfo. Require one new
nonblocking close-on-exec counter, distinct from every supervisor
counter, shared with exactly two public Scriptw workers, two encoder
workers and four HTTPS workers. The synchronous validation worker
precedes counter creation in the interpreter. Native preparation joins
it before serving. Require all children gone after shutdown, including
control loss. Check the interrupted activation shutdown path and
re-exercise slot zero on the paused POST after changing the layout.
Retain all D11–D16 gates. This covers staged read-only restored routes.
It does not establish full live SQL, authenticated production overlap,
or real publication durability.

### B11 bounded atomic response ownership

A DD caller provides a fresh private Response per dispatch. The adapter
borrows its body only for that exchange. For coded replies decode into
that destination. For identity consume each parser batch into the same
destination. The HTTP parser retains its cumulative byte count even as
the batch empties. Never store the borrow in the lease or TLS session.
Commit metadata only after successful completion. Clear provisional
bytes on every failed dispatch before returning to DD. This removes one
full-size allocation and final copy. D12 streaming still waits for each
credit and releases each provisional part. Its terminal result cannot
repeat those bytes. No change to the 8 MiB wire and decoded limits or
the separate smaller DD queue limit.

Require an empty body at the actual DD error branch in every staged
worker. Test a legal multi-record identity chunk followed by malformed
framing and a next chunk one byte beyond the remaining budget. Check
the complete control against DD/libcurl. Retain the coding suite for
late checksum failure, truncated and excessive output, cancellation,
deadlines, host policy and zero fallback calls after dispatch. B10
`content` now includes incremental identity transfer and `to_reply`
measures metadata publication only.

Run `python3 -uB tests/dd/buffer_bench.py --rounds 6` from a checkout
containing commit `4cc4fff55c830ea64564a9b11484256bbb3cdb00`.
The script builds that revision from a Git archive, checks its release
executable digest and builds current HEAD's working tree. Use the same
pinned direct tools and stock DD transport as B9. Each arm has a fresh
process per coding and size, one excluded warmup and all six permutations
of execution order. Send a three-byte POST on a new verified TLS
connection every time. Compare exact body bytes, ordered fields, status,
URL and request, and reject extra connections. The payload repeats
0–255 and compresses readily. This isolates result ownership at the
transport boundary, separate from B9's public producer and JSON overhead.

Three Linux x64 release runs gave these worker VmHWM ranges in KiB
at 8 MiB decoded. Each run measured six replies per arm and case.

| Coding | Previous | Single destination | DD/libcurl |
|---|---:|---:|---:|
| identity | 24344–24348 | 16192–16196 | 24960 |
| gzip | 24348 | 16164–16168 | 24960 |
| deflate | 24348–24352 | 16164–16168 | 24960 |
| br | 25308–25312 | 17124–17128 | 25964 |
| zstd | 26448 | 18260–18264 | 27360 |

At 256 KiB gzip the corresponding peaks were 8404–8408, 8152–8156
and 9088 KiB. The stable improvement was memory. At 8 MiB gzip,
median wall time was 79.17–83.02, 78.49–79.97 and 18.61–19.66 ms.
CPU time was 74.88–79.64, 75.05–76.31 and 16.02–16.74 ms.
Timing ranges overlap between candidate revisions. Do not infer a
general latency gain or parity with stock. These measurements cover
one worker, excluding the controller, producer and JSON expansion.

### B12 public gzip byte and CPU accounting

Run the D15 native command with both pinned DD binaries. Measure
Linux process CPU clocks over the whole round and divide by the number
of concurrent clients. Include all stock threads, or the staged owner
and every worker checked by D17. Exclude the Python request controller
and backup process. These are aggregate CPU observations. Use B10 for
individual producer stages, with a separate instrumented run.

Require the exact identity body and generate gzip independently with
zlib level 2, default strategy, one sync flush per 32 KiB part and a
final finish. Check the digest against stock DD, then require each
public response to match its expected bytes. The pinned DD stock and
C34 representations are 262,284 bytes. Their only difference is the
RFC 1952 OS field at offset 9, Unix (3) on stock and unknown (255) on
the portable writer. Require the entire DEFLATE stream, CRC and ISIZE
to match in this fixture. Never rewrite bytes in flight. D16 checks
the independent representation against the actual restored public
route and keeps the complete C34 wire hashes. This does not run the
stock DD server in CI. B9 still feeds identical C34 bytes to both
HTTPS arms and compares their decoded output.

One D17/B11 release run with 20 measured rounds produced these medians
in ms per request. CPU uses per-round totals divided by client count.

| Clients | Coding | Stock wall / CPU | Restored wall / CPU |
|---|---|---:|---:|
| 1 | identity | 2.68 / 2.56 | 1.96 / 1.84 |
| 1 | gzip | 10.49 / 9.93 | 21.88 / 21.32 |
| 2 | identity | 3.14 / 1.66 | 3.38 / 2.40 |
| 2 | gzip | 11.61 / 10.25 | 23.15 / 21.77 |

The gzip gap also shows up in process CPU. B10 observes the shared
encoder directly. The next producer experiment belongs in goose-codecs
with the exact eight flushes and incompressible 32 KiB block, comparing
match search, block choice and checksum costs. Recheck the complete
wire digests before accepting any shared change. Do not switch to a
different level, drop flushes, bypass a worker, or cache a response.

### B13 record, wait and snapshot costs

Use the B7 installed CA file, identical per-arm TLS policy, POST and
fixed replies. In the disposable instrumented worker count socket reads,
polls in the duplex pump, protected opens, application records and
application bytes. Assert the exact expected TLS application count,
body length, parse counts, signature checks and session reuse state.
Send the same record cuts on both arms. Split HTTP framing from body
appends by subtracting the nested copy timer per exchange. Record TCP
readiness waits separately from read/write syscalls and poll-set setup.
These polls can include time waiting for the producer. They exclude the
independent cancellation and idle-lease checks. Protected opens include
handshake records on fresh connections. Times overlap and include clock
overhead. No cryptographic operation or verification is elided.

Run the following commands on Linux x64 with the pinned tools and
Debian reference package. Use a full Git checkout including 002cceb for
the optional uninstrumented control. Run it three times in isolation.

```sh
python3 -B tests/dd/persistent.py --profile release --costs --count 24
python3 -B tests/dd/persistent.py --profile release --costs --count 24 --record-size 1024
python3 -B tests/dd/persistent.py --profile release --compare-baseline --count 24
```

Use a separate worker and socket per arm, one discarded warmup and
all six execution orders. Compare response bytes, status, URL, fields,
observed SNI and handshake counts. Report elapsed time and process CPU.
Keep the 64-use limit. CI uses the two-arm profile without local
history and requires the timer and record invariants in both builds.

In the initial five-record 64 KiB reused trace, opening protected records
took about 5.50 ms, the six receive copies about 19 µs altogether and
framing about 3 µs. The old trust buffer zero fill alone took about
0.54 ms per dispatch in a 65-record control. Keep TLS ownership
unchanged. Instead append the actual file bytes in bounded 4 KiB reads
without pre-filling an entire snapshot. Check the announced size and
probe one byte past the extent, including on exact page boundaries.
Keep the full byte comparison, reauthorization, immutable file contract
and fail-closed invalidation. Distro tests use real descriptors with
short and long announced extents around 4096-byte boundaries and at
the 1 MiB ceiling. In-place concurrent mutation remains unsupported.

### D18 shared native interrupts and producer selection

Require D17 with the [shared server pins](vendor/server/README.md)
at Linux b89d44f and codecs cdcdd56. Verify the shared Linux runner
and executor bindings with the native guest interrupt wired to its
lane epoch, as well as the interpreted path. Run both combined
profiles with the same D11 restored read-only routes. Keep D12 terminal
and cancellation checks, isolation, saturation and B10 mixed traces.
The C43 selector is available in the staged source. This gate exercises
the restored stream workers only. It does not verify live SQL, affinity,
a different queue format or a production native interrupt authority.

### B14 bounded queued JSON and wakeups

Keep P4 and D9–D12. In the staged four-worker adapter only, compute
the exact padded Base64 length **after** verified dispatch, framing,
decoding, and formatting the URL and each header with DD's JSON writer.
Include the closing quote and brace. Above 61,440 bytes discard the
prefix and send only the existing bounded error. Otherwise encode the
RFC 4648 body directly into the result. Its alphabet includes no JSON
control, quote or backslash. Retain the final limit check for all paths
including errors. Never change the independent 8 MiB single-transfer
contract or the incremental endpoint. No queue limit or lease changes.

The [queue harness](tests/dd/queue_bench.py) uses the staged signed
publication, four native workers and DD pump branch. Hold three TLS
handshakes open to identify a single owner. Require exact POST, SNI,
slot, serial, realm, lane, response bytes and handshake counts. Compare
against independent Python JSON and Base64, including escaped header
values, an empty body and each padding count at 61,440 and 61,441 bytes.
Require retirement on oversize even on a persistent connection, no
extra connection and joined shutdown. CI exercises this in both profiles.

For local comparisons, use a full checkout containing 510e114. Run
each arm with its own supervisor, sockets and workers. Discard a warmup,
alternate order and measure the owner plus its four workers for CPU.
Wall time includes the Python fixture. Use a 32 KiB reply on fresh and
reused connections and a 256 KiB rejected reply on fresh connections.

```sh
python3 -B tests/dd/queue_bench.py --profile release --compare-baseline --count 12
python3 -B tests/dd/queue_bench.py --profile release --compare-baseline --costs --count 12
```

The uninstrumented control is the digest-checked 510e114 binary.
The diagnostic pair uses the original pinned DD encoder or B14 with
identical clock hooks, no additional queue payload and a readiness
barrier before sending a reply. Measure submit through worker pickup,
JSON through bounding, completion qput, notification syscall path,
publication through owner wake, drain through queue fetch and owner
delivery. Signal and wake overlap. Keep diagnostic results separate
from uninstrumented timings. This is one active lane with a test
controller, not a four-lane throughput or live SQL measurement.

### B13 and B14 release observations

Three local runs per uninstrumented comparison gave these ranges of
within-run paired median wall savings in milliseconds. Negative values
indicate the candidate took longer. No timing threshold gates CI.

| Fixture | Pairs per run | Fresh | Reused |
| --- | ---: | ---: | ---: |
| B13 installed 3 B | 24 | −0.61 to 1.91 | 0.39 to 0.52 |
| B13 installed 64 KiB | 24 | −0.12 to 1.44 | 0.29 to 0.98 |
| B14 signed queue 32 KiB | 12 | −0.86 to 0.49 | 0.18 to 0.49 |
| B14 signed queue 256 KiB rejected | 12 | 1.10 to 3.14 | connection retired |

No consistent fresh success improvement. B13 reused 64 KiB medians
were 6.76–7.45 ms against 0.47–0.53 ms on DD/libcurl. Fresh medians
were 33.73–36.06 ms against 2.43–2.59 ms. With five records a separate
24-sample diagnostic gave 5.56 ms for authenticated opens, about 19 µs
for copies, 3.3 µs for framing, 86 µs in poll and 0.96 ms to read trust.
With 65 records the opens took 5.79 ms and copies about 62 µs.
In a 12-pair B14 trace, reused serialization fell from 292 to 169 µs.
Submission took 38 µs, completion qput 40 µs, notification 12 µs,
publication to wake 36 µs, drain and fetch 27 µs and delivery 25 µs.
Oversize serialization fell from 2,266 to 7 µs. Do not add B13 and
B14 savings across different hosts and trust modes.

The remaining record gap calls for independently reviewed upstream
AES-GCM and native code generation work, with known-answer, tamper,
side-channel and interoperability checks. Fresh P-256 verification
remains a separate upstream cost. Keep production blocked on the
[review checklist](SECURITY_REVIEW.md), trusted authority and time,
physical durability, supported host policy, runtime review and full
live consumer integration. The speed comparisons grant no approval.

### D19 shared poll and DEFLATE integration

Reapply D16–D18 at Linux 5283154 and codecs 690e049 using the
[current pins](vendor/server/README.md). Include the shared termination
module and its worker dependency in the trusted host snapshot. DD still
drains via the existing supervisor pipe. The standalone signal installer
is not enabled by this fixture. Do not infer deployment signal behavior
from a supervised test. Retain the C43 selector on restored read-only
routes and use the shared greedy DEFLATE implementation unchanged.

Require exact private Git blobs and both guest modes in both profiles.
Exercise all 15 C34 wire digests, complete and interrupted transfers,
simultaneous cancellation, partial writes, reset, owner drain, rejection
without replay and generation rollback. Keep B12's gzip header and stream
checks and D15's independent native stock oracle for public measurements.
The B13/B14 numbers above were collected before this repin, with
510e114 and the queued implementation in 5939aae respectively.
As the shared objects feed both worker binaries, repeat the measurements
on the selected pins before using them for capacity planning. Historical
ELF comparisons include all changes since each baseline. The B14
instrumented encoder comparison holds the shared versions fixed.

### D20 native owner registry

Keep the D16–D19 gate on Linux cf2ab24 and codecs 9438002.
Use the shared registry for process-local guest identifiers and lane
ownership. Exercise the same restored fixtures on the native and
interpreted paths, including stale handles, cross-request and cross-realm
isolation, dirty pages, interrupted responses and joined shutdown. Run
the two D16 source comparisons before updating the private snapshots.
These cases use pinned read-only route images. The newer siblings' own
SQL creation and WAL tests do not grant live SQL coverage here.

### D21 independent policy and time admission

The [Goose client](integrations/dd/authority.goose) owns one admission.
It takes two fresh, connected, nonblocking Linux Unix-domain
`SOCK_SEQPACKET` descriptors from a trusted launcher. One capability
reaches an independently provisioned policy authority and one reaches
an independent trusted-time provider. The adapter has no address lookup,
credential discovery, bootstrap, network listener or long-lived handle.
A provisioning broker must authenticate **both** peers and clients and
protect the channels. A nonce provides correlation only. Never expose
the descriptors, directory lock or admin interface to a DD worker.

The launcher holds D10's exclusive lock, stops admission and joins the
previous generation before changing the published file. Supply the
deployment scope, exact candidate identity, realm, ACL and signed artifact
from the trusted control plane. The 113-byte identity is the D10 record
without its time floor. The candidate cannot authorize an epoch or key.
Use one OS-random 32-byte challenge per admission. Every request and
response starts with the same 72-byte header in this order.

| Bytes | Meaning |
| --- | --- |
| 0–6 | ASCII `DDAUTH1` |
| 7 | operation byte |
| 8–39 | provisioned 32-byte deployment scope |
| 40–71 | challenge unique to this admission |

Require a single exact packet per direction and an exact header echo.
An extra byte, short packet, disconnect, wrong operation, scope, challenge
or missed one-second monotonic exchange deadline is terminal. Never retry
or reuse a channel. Discard the descriptors when the one-shot client exits.
All integers retain D10 little-endian encoding.

| Operation | Request after header | Successful reply after header |
| --- | --- | --- |
| T | empty | 8-byte signed UTC seconds |
| P | candidate identity with T appended | current independent 121-byte head, then exact proposed 121-byte head |
| C | the exact P response body | the exact newly committed 121-byte head |

1. Require a positive time sample no later than local UTC and at most
   30 seconds old. A time service must survive rollback and never regress.
   Require the independently committed time floor too. Never substitute
   the sample for the certificate verifier's clock.
2. The authority must already approve this deployment, epoch, artifact
   digest and public key. Its P response must come from its own state.
   Revalidate the exact signed bytes and perform D10 against that head.
   Never initialize a missing local record or infer a head from disk.
3. Only after successful local file and directory synchronization send C.
   The authority compares the current head, active approval, P challenge
   and proposed bytes atomically. It must serialize updates, persist
   before acknowledging and refuse stale, revoked or conflicting work.
   Require the confirmation and fresh time before releasing a receipt.
   Only this receipt can request D22 ownership. Keep its sample
   fixed until fresh admission. Never extend it from a request or host
   clock. If any step fails, launch nothing. A split commit requires
   independent reconciliation and fresh admission. A lost reply after
   successful remote commit can be resolved by a fresh matching restart.
4. Keep D10's explicit operator preselection of legacy libcurl separate
   from this flow. Managed failure never selects legacy. The controller
   cannot replay a dispatched request on restart. A policy or clock-loss
   notification invokes the existing drain. Autonomous detection,
   authority-side fencing of multiple hosts and bounded revocation of
   running work require deployment integration.

[Restart tests](tests/dd/restart.py) start fresh AOT launchers against
two [disposable services](tests/dd/authority_peer.py) retained across
restarts. Provision once into an isolated directory, remove the record,
restore stale local state and require independent approval on every
attempt. Exercise missing, stalled, malformed, oversized and wrong-scope
peers, stale, future and regressed time, replay of T, P and C responses,
an unauthorized higher signed epoch, lost and invalid confirmations,
indeterminate commit resolution and key rotation. Keep the six process
cuts, two failed fsync cases, negative rollback control and DD/libcurl
preselection tests. D16 also requires cold denial before public readiness,
a drained partial POST on policy outage and no replay on recovery in the
actual staged event loop across both guest modes and direct profiles.

The two test services live in separate local Python processes. They share
the machine's clock and kernel and accept test-only admin commands.
D25 persists policy across process death on the same filesystem. This tests the client contract under trusted provisioning.
It cannot demonstrate trustworthy UTC, independent persistence, secure
time distribution, hostile-host protection or recovery after power loss.
See [independent review](SECURITY_REVIEW.md) before any traffic change.

### D22 exclusive ownership and bounded retirement

[Run the restart suite](tests/dd/restart.py) on both direct profiles.
It includes [the two-supervisor races](tests/dd/fencing.py). Both use
the same disposable policy and time services, different private state
directories, exclusive locks and independent local DD worker pools.
A second directory does not authorize a second owner. D21 confirmation
alone must never start work.

**Claim.** The ticket combines the exact confirmed 121-byte record and
the 32-byte challenge used to commit it. Send it as the body of F on a
fresh authenticated policy capability with the D21 header and a new
challenge. Reply with the exact ticket, a positive non-recycled i64
fence number and a positive i64 lifetime in milliseconds, both little
endian. Require an exact response and the fresh D21 time check. A single
authority serializes the following decisions for each deployment.

- Only the latest confirmed ticket can win. Accepting P cancels any
  prior unused ticket **before** returning the prepared record, even
  for byte-identical heads. Interruption or reconciliation never
  resurrects it. Require fresh confirmation after recovery. Atomically
  consume the winner, record ownership before replying and refuse any
  P, C or F that could create overlap. No implicit renewal.
- A new approval must advance the highest approved epoch. Rotation or
  revocation invalidates unused tickets and closes the live watch.
  Withdrawal cannot be undone by presenting the revoked epoch.
- Require authenticated evidence of completed shutdown for the matching
  owner before releasing the fence. In this fixture the trusted launcher
  sends D with the 32-byte ticket challenge and 8-byte fence number on
  the private broker admin channel **after** checking the owner exit and
  worker joins. Missing or stale evidence never authorizes takeover.
  The fixture models a trusted launcher, without remote attestation.
  EOF, expiry, a lost claim reply or loss of the launch host alone leaves
  ownership blocked. If join cannot be proved, require an independent
  external fence before recovery. Never recover authority from local disk.

**Watch.** The [direct Goose watchdog](integrations/dd/authority.goose)
has no filesystem grant. It holds the live policy capability and the sole
writer of a local pipe. DD inherits only its read end. Use one absolute
monotonic deadline from before F, capped by 25,000 ms and the remaining
30-second time sample window. Signals do not extend the deadline. Data,
HUP, error, timeout, launcher death or watchdog exit closes admission
through the existing DD drain path. A silent partition cannot renew the
lease. The harness uses complete serial control commands from the trusted
launcher. The wall clock and TLS checks still apply independently.

**Local bound.** Require all worker PIDs gone within 2,000 ms of a
connected revoke or rotation command. For silent loss or expiry require
join by the launch attempt plus its lease plus 2,000 ms. The partition
and expiry cases use 3,000 ms grants and require the watchdog to remain
live until expiry. The maximum fixture budget for a silent partition is
therefore 27 seconds from launch. Measure from before the operation to
observed exit, without first calling drain or closing the request pipe.
This is a test bound for a scheduled, healthy host and responsive kernel.
It is not a real-time guarantee for a stalled host, suspended VM or
partitioned fleet. Only confirmed retirement permits handoff.

Synchronize two competing F calls with a barrier. Require the latest
ticket to win regardless of arrival order. Saturate 16 slots with three
parked TLS connections, one partial POST and twelve queued jobs in each
of four cases. Check closed peers, no queued connections, no delivery,
no stale release, no replay or stock retry. Exercise higher-epoch signer
rotation, silent partition, natural expiration, explicit withdrawal,
stale replica refusal and recovery from a separately confirmed head.
Reject malformed, replayed, zero and excessive grants without admitting
another claimant. Preserve D21 negative certificates and stock selection.

### D23 two restored DD supervisors

Run both direct profiles through D16 with private source comparison.
[The public race](tests/dd/lifecycle.py) uses D22 on both actual DD
poll loops, interpreted and native. They run in succession under an
exclusive owner. Contending launchers have distinct generation directories
and locks. Only the successful F claimant can start a listener. The
test synchronizes both claims at a barrier. It requires the older
confirmation to lose independently of request arrival order.

| Event | Required observation |
| --- | --- |
| Rotation while saturated | Four partial upstream responses, including compressed Scriptw, and twelve queued requests. Require 16 finished and stopped slots, no complete prefix, no queued upstream, zero stale delivery and a joined old pool before release. |
| Silent partition | Drop the revocation signal on the live capability while a new signer is approved. Require the old watchdog to stay live until expiry and reject the competitor until explicit release. |
| Expiry | Require a fresh direct AOT owner at the new head and autonomous shutdown of its partial POST without a revoke message. |
| Restart and withdrawal | Deny a stale replica. After independent reconciliation launch a new owner, withdraw while streaming, require an incomplete response, and deny the withdrawn epoch after retirement. |

Apply D22's 2-second join allowance and 3-second short leases. Check
the upstream closes, a partial downstream stream never terminates
successfully and no extra connection remains after exit. The fixture
also preserves D11 supervisor SIGKILL and D12 live codec checks.
Neither these cases nor the timer gives an end-to-end delivery guarantee
for bytes already on the wire. Keep DD's pre-dispatch stock option
separate. Never replay a cancelled or interrupted operation.

### D24 worker withdrawal during a controller pause

The D22 slot cancellation sweep is sequential. Waking one worker can
let it dequeue another job before the controller reaches that slot.
Every managed worker must therefore check the generation watch before
assignment and connection, including reuse. Poll the same watch alongside
the socket and slot on every I/O wait. Readiness, EOF or error defeats
socket readiness. Workers never consume from or close the shared watch.
The controller still owns slot cancellation, result disposal, the parked
lease decision and join. Never acknowledge retirement on watch loss.

In the explicit withdrawal case stop just the managed controller with
SIGSTOP and confirm the stop via waitpid. Leave the watchdog and workers
scheduled. Withdraw the grant while one POST is partial, three connections
are parked and twelve jobs are queued. Before SIGCONT require all 16 local
completion notifications, zero signalled slot eventfds, no upstream
connection and no consumer output. Resume, discard, close the parked
leases and require join within the original two seconds including the
pause. Run with both direct profiles in [restart.py](tests/dd/restart.py).

This probes a specific cancellation ordering. It cannot retract a syscall
already authorized by the last readiness check or provide an atomic
network fence. A paused host or unresponsive controller can keep a grant
unavailable indefinitely. Require proven join or independent egress
isolation before handoff.

### D25 durable disposable broker recovery

Run `python3 -B tests/dd/restart.py --profile fast` and repeat with
`--profile release`. The direct Goose admission client and managed DD
worker use the existing D21–D24 protocol. Only the external policy test
process owns the [store](tests/dd/broker_store.py). The independent
clock fixture remains volatile. The store is disposable after each test.

**Storage contract.** Bootstrap once on an empty, private local directory
outside both launcher grants. A nonblocking exclusive directory lock
precedes any read or write and lives until process exit. Hold one fixed
length head per scope. Encode the format and scope, committed record
(including its observed time), highest approved epoch, approval or
withdrawal, pending commit, last allocated serial and optional active
owner. Validate sizes, checksum, domain and state invariants on recovery.
The checksum detects accidental corruption. It provides no authentication
or detection of a consistent disk rollback. A missing or damaged head
requires independent recovery. Never bootstrap from a launcher's copy.

Write the next record, fsync it, rename over the head, then fsync the
directory before a successful reply. On any write fault exit without
acknowledgement. For a visible rename, synchronize the directory on
restart before serving. Ignore incomplete or even synchronized staging
files. SIGKILL leaves the kernel and filesystem cache running. The
observed rename boundary cannot predict power-loss recovery.

**Recovery contract.** Every restart drops all unclaimed tickets and
quarantines prior approvals, even when a failed withdrawal left the old
approval on disk. Keep the highest epoch and owner. An independent admin
must reconcile any pending commit as a floor and approve a strictly higher
epoch. Reconciliation alone authorizes no grant. Only the authenticated
launcher's matching proof after joining the original workers releases
an outstanding claim. Never infer release from a dead broker, a dead
watchdog, a timeout or a lost response.

| Interrupted operation | Before rename | Visible rename including uncertain directory sync |
|---|---|---|
| Claim F | No grant reply or new owner. Drop the ticket. | Preserve the owner even without a reply. Block takeover across subsequent restarts without external proof. |
| Withdrawal V | Quarantine the old approval. | Retain withdrawal. |
| Release D after join | Retain owner. Reassert the same independently established join proof. | Owner is gone. Reject stale proof against every later owner. |

[The test matrix](tests/dd/broker_recovery.py) sends SIGKILL after a
partial write, file sync, rename and directory sync before reply. Inject
EIO via strace at the actual file and directory fsync for each operation
and check syscall order. Require 18 cases per profile. On withdrawal
saturate 16 slots and check closed leases, silent queues, absent replay
and D22's connected join bound. Check contention on the same directory,
scope mismatch, refused reinitialization, missing and damaged records,
lost confirmations, pending decisions and stale release proofs. Keep
D10's negative control for rollback of both trust domains.

Deployment still requires independently provisioned identity, durable
linearizable and rollback-resistant storage, trusted UTC, independent
egress fencing for an unreachable owner, target filesystem power-loss
and failover tests, and independent review. A cooperating local flock
cannot order writes across hosts or a replaced directory.

### D26 ordered process resume

[The restart suite](tests/dd/fencing.py) suspends the DD controller,
all four workers and the AOT watchdog with SIGSTOP using Linux pidfds.
Require observed stopped states. Keep the independent policy process,
time fixture, kernel and competing launcher running. Silently partition
the old watch, approve a higher epoch and leave all six processes
stopped beyond the 3,000 ms grant. Require the competitor to lose before
and after expiry. The external harness keeps DD stopped during watchdog
resume. Require watchdog exit within one second, restore DD scheduling
only after watch closure and require all workers joined within two
seconds from watchdog resume. Require no queued connection, delivery,
fallback or takeover until confirmed join. Record host monotonic and
boottime elapsed during the pause.

The pinned Linux x64 wtime-aot clock implementation at
`5349e35a9270489c0b3c622598d2223ea6611d55` maps `clock_ns()` to
elapsed CLOCK_MONOTONIC and `time_ns()` to CLOCK_REALTIME (see
`src/aot/x64_codegen.goose` and `src/aot/x64_host.goose`). The watchdog
keeps its own absolute deadline. Never compare process-relative clock
origins between launchers. Elapsed monotonic time advances when a
process is stopped on an awake kernel. Linux CLOCK_MONOTONIC excludes
system suspend. CLOCK_BOOTTIME includes system suspend and is sampled
here only by the harness. Neither establishes trusted UTC or reliable
elapsed time after VM restore. Wall time can step. The TLS validity
and admission time checks remain independently mandatory.

A stopped watchdog cannot signal expiry until scheduled. This test
assumes an external ordered resume barrier. It does not test unordered
thaw, whole-host sleep or restoration of a VM snapshot. Keep deployment
blocked until the host quarantines egress and delivery before thaw,
retires pre-suspend leases, and revalidates independently provisioned
time, policy and ownership before fresh dispatch. Exercise the real
clock, host lifecycle and independent fence under suspension and rollback.
Do not count the pause as meeting D22's scheduled-host retirement bound.

### D27 DD provider ownership and unbound imports

Follow [the L51 handoff](DD_ABI.md). Both profiles require exact unsupported
signatures on both original and trusted scheduler linkers, no output ELF
and an explicit blocked status. Local verification additionally compares
the pinned private goose-linux provider table and full-link inventory.
Preserve the typed staged HTTPS path and all policy and no-replay gates.
The full server and independently reviewed WebCrypto provider remain open.

### D28 Registered DD HTTP calls and closed resolution

[The handoff](DD_ABI.md#d28-registered-http-experiment) requires two
separate results. The private full-link experiment must remove all six
HTTP imports and stop on exactly five WebCrypto imports. The runnable
[JS test](tests/dd/js_fetch.py) must observe the POST target, headers and
binary payload on the TLS peer and the final 201, URL, header and binary
body in DD fetch following an informational 103.

Only a supervisor-confirmed generation, realm 7 and the exact signed
rule for fixture.test:8443 may dispatch. Retain DD's allowlist and
revalidate the logical host and port. [The DNS fixture](integrations/dd/fixture_dns.goose)
uses TCP to a supervisor-pinned loopback port. Require a matching random
ID, the absolute IN A question, authoritative untruncated success,
a bounded answer set as specified by D40, and only the pinned IPv4
loopback address 127.0.0.1. Require that exact address again
with the assigned physical port before connecting. Keep the original
hostname for SNI and certificate validation. Use one connection per
assignment, no resolver cache, retries, OS lookup or fallback. General
DNS, other answers, arbitrary network destinations and proxying remain
unsupported. All fixtures and keys are disposable.

### D29 JS cancellation and delivery fences

Require [the JS fixture](tests/dd/js_fetch.py) on both direct profiles.
Count actual DD submissions, outstanding jobs, JS pins and queued messages.
With four workers held after POST, cancel the fifth job through DD's JS
AbortController. Require its slot event readable, no DNS on dequeue and
exactly one rejected promise. Abort a busy worker and a resolver read,
then verify independent responses and slot recycling. Require no stale
observations, extra TCP connections, outstanding transfers or children
after shutdown with an interrupted POST. The fixture uses one JS isolate.

The scheduler and worker share the same absolute monotonic expiry from
submission. Expiry covers queue wait, resolution, connect, TLS, response
and return queue through the scheduler's delivery decision. Test stopped
workers, stalled DNS, partial body and a stopped scheduler with completed
TLS. Do not renew a deadline or convert an expired success back to
success. This excludes time after posting to the JS lane, JS execution
time and system suspend. Test timeouts are 2.5 s under a 25 s owner grant.
The D26 ordered host resume and independent fencing requirements still apply.

Require rejection of off-route addresses, invalid physical ports, wrong
DNS frame length, ID, flags, answer count, question, type, record length
or EOF. Reject a redirect outside the DD rule before resolution. Reject
invalid signature, wrong EKU, expired leaf and mismatched SAN with matching
CN. Independently check the name fixture with OpenSSL. Test coded header
removal on gzip, incomplete EOF and overflow of the result packet.

### D30 Independent stock EVP behavior

Run [the reference](tests/dd/evp_reference.py) separately from candidate
compilation in each profile. Require the pinned sources, loaded reference
version, published vectors and rejection behavior listed in the
[operation inventory](DD_ABI.md#d30-stock-webcrypto-reference). This tests
DD's old native provider only. Keep D27, D28 and the explicit full-server
blocker until a reviewed direct implementation passes independent tests.

### D31 Typed WebCrypto contract

Require [the D31 subset and resource ceilings](DD_ABI.md#d31-bounded-webcrypto-provider).
Run [the actual decoder](tests/dd/evp.py) against 38 independently
generated stock WebCrypto cases, with published answers for each family
and a separate D30 native executable. Compare AES-GCM seal and open for
both key sizes at 32, 64, 96, 104, 112, 120 and 128 bits, including empty
messages. Reject changed ciphertext, AAD and each altered tag byte. Keep
TLS verification at 128 bits. Reject malformed frames, unsupported tag
sizes, excess work and invalid dimensions. Require
no previous result after failure, isolation of caller buffers, rejection
on signalled watch or deadline, and recovery on subsequent valid frames.
Both direct profiles must pass. No approval for production key material.

### D32 JS bridge and complete registration

Use [the D32 reproduction](DD_ABI.md#d32-js-and-full-native-registration).
Require exact DD JS digest, sign, verify, deriveBits, seal and open results
including empty plaintext. Test input mutation after key import, nonextractable
keys, incompatible usages, corrupt tags, unsupported tags and hashes,
integer wrapping, excessive frame and work, rejected call 33 and next-turn
recovery. Revoke a queued job and require no observer result, no socket and
a joined isolate. Repeat all D29 checks on the same registered runtime.
The private full-link gate requires all eleven calls bound, static server
usage, and the existing SQL and encoder checks. Keep D27/D28 as negative
controls. Private full linking is separate from the CI JS subset.

### D33 Full registered executable

Repeat the D32 JS and D29 network contract in the [instrumented full
executable](DD_ABI.md#d33-full-server-js-exercise) on both profiles.
Require successful server CLI usage and the registered guest controls
before the same server ELF runs test signals through its actual isolate
and scheduler. Reject missing private inputs, compiler or import drift,
an unsuccessful native link or partial JS output. Keep hosted CI and
private evidence distinct. Live deployment remains out of scope.

### D34 Shared native registration

Run D28 and D33 through the pinned Linux L59 selector in [DD_ABI.md](DD_ABI.md).
Preserve Linux's import and compiler audit, static server usage, fragmented
encoder probe, 32 registered replies, batched KV resume and cancellation
of proposal 43 followed by readback of 42. Require all child processes to
exit. Test the HTTPS registration from this checkout. Linux's own HTTP-only
pin and socket fixture remain separate controls.

### D35 WebCrypto operation ownership

Before entering a provider and again before releasing a successful value
require scheduler confirmation of the same positive deployment realm and
isolate instance in a live slot. Reject invalid indexes, retirement, abort
and shutdown. The launcher watch and turn deadline remain independently
mandatory. Reproduce with D32 and D33 in [DD_ABI.md](DD_ABI.md). Keep the
provider synchronous, with no exported native key handle.

### D36 Native worker key lifetime

Run the private D33 command with Node v24.22.3 and OpenSSL 3.5.9 as
specified in [DD_ABI.md](DD_ABI.md#d36-native-module-and-service-comparison).
Require two signed launcher epochs with independent DD module heaps and
a rejected return to the old policy. Compare the same JS module against
stock for every supported primitive family, negative inputs, service
serialization and key use across calls. Deny unsupported tags, IVs and
HKDF SHA-1 explicitly. Require fresh keys after cancellation, replacement
and rollback, including a new instance of the same realm. Reject a
pending result and a queued call on publication. No extra reply, network
activity, surviving child or outstanding service lease is acceptable.

### D37 Composed socket gate

Require the [L59 socket variant](DD_ABI.md#d37-companion-socket-probe)
in addition to D34's registered KV run. Run the same D36 executable
checks and the unmodified sibling socket suite on both profiles.
Keep the guest's disposable write permissions separate. An HTTP-only
link, a partial socket suite or an absent JS result must fail.

### D38 Warm deployment and rollback

Use [L59 and SQLite's nine-column historical lookup](DD_ABI.md#d38-shared-persistent-native-gate)
in both profiles. Require the real private API, original deployment IDs,
a drained live generation, independent stock recovery and the same full
native executable for both the persistent selector and JS controls.
Keep writable state confined to disposable fixtures.

### D39 Persistent JS, WebCrypto and outbound delivery

Extend [D38](DD_ABI.md#d38-shared-persistent-native-gate) with the
[deployed worker contract](DD_ABI.md#d39-persistent-js-worker). In the
same executable require authenticated deployment, two public route
versions, two restarts, storage-backed rollback during a partial TLS
response and revocation. Verify the exact active and historical rows on
stopped-database copies. Require nonextractable key state to start empty
after every replacement or restart, correct Node-compatible signatures,
verified TLS and no replay. Failed authorization, wrong-worker rollback
and an unsupported overflow write must preserve the active deployment.

### D40 Bounded DNS answers

Run the D32 JS case and D38 persistent gate. Require the
[wire and policy checks](DD_ABI.md#d40-dns-answer-policy) in both.
Test direct and compressed names, positive and zero TTLs, an eight-record
maximum, short and oversized frames, malformed flags, address drift and
mixed responses. Reject the entire set on any disallowed answer. Require
selection by trusted preference and unchanged output on malformed input.
The test adapter must still resolve and connect exclusively to loopback.

### D41 Signed JS assignments

Keep DD's publication path, monotonic authority, UTC sample, admission
ticket, watchdog and signed CA bundle. Extend that bundle with worker
identities and approved releases. Use the validated snapshot for both
HTTPS and JS ownership in the persistent selector. A v1 bundle cannot
grant a worker assignment. There is no unsigned lookup or fallback.
See [the exact format](DD_ABI.md#d41-authenticated-worker-assignments).

Run `python3 -B tests/dd/assignments.py --profile fast` and repeat with
`release`. Both are also covered by the restart suite. Require a valid
two-worker table, malformed signed tables rejected without committing,
a pinned body mismatch, unavailable policy, invalid time and stale head
denied. This admission check alone does not prove active JS enforcement.

### D42 Persistent assignment enforcement

Run the D38 persistent gate in both profiles. Before restoring any
worker require a D41 table at the supervisor's admitted head. Use the
same policy lookup on deployment, restoration and rollback. Refuse
unapproved source, configuration, name, assets and egress changes before
activation, even with a valid DD admin token. Verify the previous route
and key survive, including on authorized SQL overflow failure. Check
the current assignment at WebCrypto ownership confirmation, HTTP
submission and the generation watch at delivery. Keep cancellation and
delivery bound to DD's isolate instance. See [the persistent gate](DD_ABI.md#d39-persistent-js-worker).

### D43 Concurrent publication, authority and ownership

Run [the D43 lifecycle](DD_ABI.md#d43-concurrent-persistent-publications)
with D38 in both profiles. Authenticate both clients at DD. Race two
names and two rollbacks of the same name. Require isolation of retained
POSTs and keys, cancellation of replaced queued and active jobs, and
agreement across live responses, stock SQL and restart. Test denial of a
signed release for a different worker, a signed storage failure, a
withdrawn active worker, a stale receipt, a stale signer and superseded
release digests. Require expiry through a partition, explicit revocation
and joined shutdown with no extra submission, DNS, TLS, client delivery
or fallback. Report the storage size restriction separately. Only
concurrent clients against DD's existing serialized writer are covered.

### D44 Recovery between selection and publication

Run the [D44 interruption cases](DD_ABI.md#d44-interrupted-sql-selection-and-runtime-publication)
through the same D38 composed direct build. Require original history on
loss after JS preparation and the selected SQL ID on loss after commit.
Verify this with independent SQLite before recovery. A new controller
must confirm a current grant and check the active row against that grant.
A previous release is never an implicit fallback. Require zero launches
on denied admission, supervised retirement within two seconds on live
loss, no extra dispatch, no stale completion and no automatic replay.

Exercise competing submissions, leader and process-group loss, signer
rotation, explicit revocation, actual broker termination and offline
admission. Repeat withdrawal on deploy and rollback. If a control error
reaches the client after observed withdrawal it must indicate a
non-retryable conflict. Missing replies require independent reconciliation.
The test only covers the two named boundaries and ordinary process
recovery on the pinned Linux and SQL stack.

### B15 exact installed CA comparison and B7 replay

For the D5–D7 explicit and installed PEM paths, retain the complete
bounded descriptor read, EOF probe, source name, mode, time checks,
generation invalidation and pool revalidation on a miss. Compare each
4096-byte page as exactly 512 unsigned 64-bit values using Goose's
checked, owned array deserialization. The temporary frame contains a
canonical two-byte length prefix and one page. Require successful loads
of both arrays and exact equality. Compare the remaining 0–4095 bytes
directly. A length difference always misses. A failed conversion is
a miss and can never authorize reuse. Keep the signed publication
parser, trust policy, TLS implementation and lease lifetime unchanged.

[roots.goose](tests/dd/roots.goose) compares unaligned, binary, equal and
unequal input lengths near page boundaries, then mutates each of 8209
byte positions in turn. Run it through [distro.py](tests/dd/distro.py)
with the existing maximum-size, stale extent and rotation controls.
[serial.py](tests/dd/serial.py) must reject a same-length corruption on
the first page before sending another request on a verified connection.
Retain issuer expiry, hostname, cancellation, no replay and 64-use tests.

Use [persistent.py](tests/dd/persistent.py) with `--published` to restore
the B7 server's single write and two-client ordering at 72c9b49. The
default remains the B13 record-cut control. Each round starts new workers
and sockets. Exclude one checked warm-up per cell. Preserve both response
sizes, every returned byte and B7's handshake and trust conditions.
Use 24 requests per cell for each of three rounds. Report the sample
median and nearest-rank p95 separately by connection mode and round.

Use `--compare-snapshot` in a full checkout to add the digest-checked
e8c98dd worker to the same loopback server and rotate all six orders.
For `--costs` verify both Goose traces including certificate checks,
record counts and complete body delivery. Separate comparison, full
trust acquisition, issuer signature, CertificateVerify and record
opening. Never use instrumented timings for the README comparison.
Record each worker's peak resident memory after warm-up and at the end.
CI exercises the algorithm and trace assertions on both direct profiles.
Do not gate correctness on noisy wall-clock performance.

### B16 fresh-handshake guard and acceleration boundary

B16 supersedes B15's page conversion. Restore the exact byte comparison
from e8c98dd on both trust paths. Keep the complete read and EOF check,
metadata, freshness, revalidation, invalidation, same-size corruption and
D7 rotation tests. The B15 page helper and its internal conversion tests
are retired. A faster substage alone cannot justify a fresh request loss.

With the [B15 driver at acaff70](https://github.com/mewhhaha/goose-https/tree/acaff70e0c7ec9f0b9093646afa70e412ad7cbbf)
and the same direct release pins, run these separately on a full checkout.

```sh
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 5 --compare-snapshot
# At B16, with the DD linker inputs available
python3 -B tests/dd/accelerator.py
```

[Paired recheck](docs/benchmarks/b16-guard.txt) on one logical CPU,
rotating all six orders with stock, found the B15 fresh arm slower in
three of five rounds at 64 KiB and four at 3 B by paired median. The
64 KiB control-minus-B15 values were −1.911, −6.570, −0.646, +2.499 and
+2.323 ms. This repeats the direction of the earlier pinned runs. Timing
scatter precludes assigning the difference to the comparison itself.

The second command checks the pinned bigmongoose 0.9.5 source hash,
compiles separate Wasm64 detector and bulk GCM entry points and tests
each on standalone and DD x64. Both linkers currently reject both
imports (link exit 4, probe exit 77). The minimum demonstrated missing
interfaces are truthful `env.gslc_cpu_crypto` (no arguments, i32 result)
and `env.gslc_gcm_blocks` (eight i64 arguments, i64 result). This is a
linker limitation, not evidence about the physical CPU. No bulk call
executes. Require reviewed direct lowering or equivalent supported
provider bindings including all reachable block, tail and key operations,
feature and OS checks, Wasm bounds and alias validation, counter and
authentication-state semantics and independent differential and
side-channel review before enabling acceleration. Link success alone
cannot pass this gate. No capability substitution or C fallback.

#### TLS record integrity gate

Both direct profiles of [tests/test.py](tests/test.py) must pass
[crypto.goose](tests/crypto.goose) with SHA-384 traffic keys, a padded
TLS 1.3 AES-256-GCM record containing a NUL and a second record at
sequence one. A one-bit change at every header, ciphertext or tag byte
in turn must fail with no returned plaintext or sequence advance.
Reopening the first record at sequence one must fail authentication.
The second known record must still open at the expected sequence.
These are standalone record checks. A live TLS authentication failure
is terminal. Never try the next record on a failed connection.

Independently regenerate and check both public vectors offline with
`python3 -B tests/record_vectors.py` using `cryptography==50.0.0`.
The direct clients do not import this reference implementation.
[client.goose](tests/client.goose) must also complete a verified exchange
with one-byte delivery and another with coalesced records. Corrupt the
second tag in a coalesced input. Require the peer to receive the fatal
bad_record_mac alert and the client to report TLS failure, wiped keys,
no response status and no buffered body. Keep all existing hostname,
issuer, validity, usage and streaming tests.

#### Record staging experiment

The shipped worker uses the original pinned record accumulator.
[The rejected variant](tests/dd/borrow-record.patch) is only selectable
through `tests/dd/persistent.py --borrow-records` on a disposable benchmark
worker. It feeds complete, checked, immutable input slices directly to the
same synchronous record handler when no prefix is pending. Partial and
invalid records still enter the original bounded accumulator. Never move
authentication, parsing, sequence checks or plaintext delivery outside
the existing handler. Keep this control separate from the library build.

With `--costs`, check direct and staged bytes against the exact wire
length on each reused response. The controlled peer uses no padding or
post-handshake messages. Count the five-byte header, inner type and
16-byte tag per record. Keep the B15 trace schema for historical controls.
Always check URL, headers, body, handshake count, descriptor stability
and no extra connection. Only accept an optimization with repeatable
request-level improvements and no fresh regression. See
[the complete measurements](docs/benchmarks/b16.txt).

### Recursive DNS answers for the standalone DD host

The independent `integrations/dd/resolver.goose` parser handles a single
recursive A or AAAA question on a trusted TCP connection. It checks the ID,
question, opcode, status, truncation and message boundaries, follows at
most 16 aliases and returns only matching answer records. Compressed names
use backward references with bounded expansion. The host enforces egress,
address policy, cancellation and deadlines before connecting. Existing
signed assignments and their authoritative DNS parser remain separate.
This parser neither authenticates the resolver nor grants access to an IP.

The following Linux x64 check passed both direct profiles on an unordered
compressed chain with unrelated glue, all truncations, mismatched header
and question fields, bad lengths and cycles.

```sh
dir=$(mktemp -d)
cp integrations/dd/resolver.goose tests/dd/check_resolver.goose "$dir"
for opt in -O0 -O2; do
  goosew "$dir/check_resolver.goose" --target wasm-direct --wasm-memory64 --no-daemon "$opt" -o "$dir/check.wasm"
  wtime-aot "$dir/check.wasm" --backend x64 -o "$dir/check"
  "$dir/check"
done
```

### Installed PEM bundles with P-521 anchors

The standalone host can provision an installed PEM bundle with column-zero
`#` comment lines between certificates. The strict managed parser remains
unchanged. Comments inside a certificate and unknown lines abort the
entire import. Installed P-521 anchors receive the same point, signature
encoding, issuer and time checks as other supported NIST curves. This
covers PEM input only and conveys no trust in a distribution's other
policy databases.

`python3 -B tests/dd/installed_ec.py` passed both direct profiles. It
compares the retained DER bytes with OpenSSL's generated P-521 certificate
and checks both malformed bundles. A DD startup probe admitted all 113
anchors in the tested Linux PEM export, including the P-521 root.

The recursive parser now matches A and AAAA separately. It checks the
returned question type and class and the family-specific record length
before collecting addresses. The direct parser tests above also pass for
a compressed CNAME to AAAA, an unrelated A record, a mismatched question,
and a short AAAA value in both profiles.

### B17 runtime performance target

The goal is to beat DD's native libcurl and OpenSSL transport in **all
four cells**. Recheck after material changes and before recommending
replacement. A faster benchmark alone cannot approve deployment.

| Warm worker POST | Fresh TLS | Serial reuse, opt-in |
| --- | --- | --- |
| 3 B body, duplicate cookies | small API call | repeated small calls |
| 65,536 B binary body | download | repeated downloads |

Use [persistent.py](tests/dd/persistent.py) and a full checkout. Historical
archived B17–B44 logs used goosew v2026.6-5 and wtime-aot v0.15.0 to rebuild
the pinned controls (such as a1437881cddd78d3647509521a8a8b567e591621) and
verify their x86-64-v4 profile digests. Current builds use the
[direct compiler pins](scripts/toolchain.sh) goosew v2026.6-11 and wtime-aot
v0.18.4 with the same trusted DD bindings, guard pages and CPU; new B17
qualification runs must re-establish matched controls under the current
toolchain rather than mixing historical binary digests across toolchains.
The third arm independently compiles DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae's
checked curl.c with GCC -O2 and Debian libcurl 8.14.1 / OpenSSL 3.5 on Debian x64.
No C code in either Goose arm. Keep fast (-O0, baseline) separate from release
(-O2, optimizing).

Each arm uses one worker per cell per round. Issue the same verified
binary POST to the same loopback TLS 1.3 peer with HTTP/1.1, X25519,
AES-256-GCM, a local P-256 chain, the same installed CA file (Debian
20250419+deb13u1 plus fixture) and TCP_NODELAY. No session resumption.
Retain stock's CA cache and Goose's full-file check at dispatch. Check
every response, URL, final header order, body, connection count and
absence of extra connections. Accept the two existing status-line
representations. Fresh requires 25 handshakes including the first
request. Reused requires one. Report first command separately, including
initial CA load but excluding process creation. The worker may still
be starting. This is not a measurement of cold boot or disk access.

Time command submission through checked binary completion. Exclude JSON,
JS, queue and DNS. Use 24 warm requests per cell and six rounds, rotating
all six arm orders within each round. Report wall and worker CPU p50
and nearest-rank p95 plus peak worker RSS. For a **win** require lower
release wall p50 and p95 against stock in at least five of six rounds
in each cell, both middle round statistics at least 5% lower, and no
regression against the previous worker. Reject a candidate if a cell
regresses by 5% or more at the median of round p50s or p95s against
the control. Require repeatable improvement in at least one cell
before adoption. Treat mixed results, failed checks and missing samples
as no win. Never substitute pooled, isolated or instrumented timings.
Retain the published baseline and profile providers separately until a
candidate passes. Preserve the existing conformance, security and
durability gates, including routing, A/AAAA, WebCrypto, trust rotation,
failure handling and no replay. Keep the full JS path a separate gate.

```sh
for profile in release fast; do
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 24 --rounds 6
  taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 6 --rounds 3 --costs
done
```

#### Routed compatibility check

Run `python3 -B tests/dd/routed.py --profile release` and repeat with
`--profile fast` on an IPv6 loopback host. Keep this separate from the
TLS timings. The direct resolver test checks A and AAAA replies and
malformed input. The DD transport test passes an already connected
`::1` socket to the worker, rejects a reusable HTTP lease, verifies the
exact bracketed Host and coding headers, receives a close-delimited
binary body and requires socket retirement. The logical port is fixed
while the fixture routes it to an ephemeral local listener. This does
not exercise an external IPv6 resolver, authorize new destinations or
count cleartext as a verified HTTPS success.

#### B17 direct provider gate

[provider.py](tests/dd/provider.py) calls the real AES-GCM entry points
with a 16,385-byte TLS-shaped input, full tag and five-byte authenticated
header. Compare every ciphertext and tag byte against independent
`cryptography==50.0.0` AESGCM. Require exact decryption and rejection
with zeroed output for separately changed ciphertext and tag. Test the
shipped bigmongoose 0.9.1 with the existing full-tag TLS entry point
and the unmodified 0.9.5 provider at 5fa62c6577d1df4854e15cdd74c11fedf1a4b251.
Check individual source hashes and each direct tool. Do not pass any
synthesized CPU features. The bulk reachability module is link-only.

After [tool setup](README.md#run-the-tests) use
`python3 -B tests/dd/provider.py` for both pinned profiles and linkers.
Exit 77 records an unavailable capability. A build error outside the
recognized imports, unexpected output or failed vector is a failure.
To repeat the additional standalone check, use these separate,
digest-checked release archives in the ignored build tree.

```sh
mkdir -p build/b17/alt
(
  set -eu
  cd build/b17/alt
  curl -q -fsSL --proto '=https' https://github.com/mewhhaha/goose-to-wasm/releases/download/v2026.6-10/goose-to-wasm-v2026.6-10-linux-x64.tar.gz -o goose.tar.gz
  curl -q -fsSL --proto '=https' https://github.com/mewhhaha/wtime/releases/download/v0.17.3/wtime-aot-v0.17.3-x86_64-unknown-linux-gnu.tar.gz -o aot.tar.gz
  echo 'b82c4d414c970dad8f34e13b17707ba4d6f62cafcc01210b85fed7e30bb405a3  goose.tar.gz' | sha256sum -c -
  echo 'b3528e6e16ddd1c759248d9f5816e01b91488a5f46c414644ac92f82cbbde444  aot.tar.gz' | sha256sum -c -
  tar xzf goose.tar.gz
  tar xzf aot.tar.gz
)
python3 -B tests/dd/provider.py --extra build/b17/alt
```

[Observed results](docs/benchmarks/b17-provider.txt) show six passing
0.9.1 vectors across both profiles and three linkers. In all six builds
the actual 0.9.5 entry point stops at `env.gslc_cpu_crypto` and the
independent bulk module stops at `env.gslc_gcm_blocks`. The 0.9.5 vectors
could not execute. Upstream describes the accelerated bulk call as a C
kernel. The project requires reviewed native AOT support for the
[B16 interfaces](#b16-fresh-handshake-guard-and-acceleration-boundary),
including all operations reachable after that first link error.
Neither compiler change nor C linkage is part of this experiment.
The supplemental release pair was only a provider probe. It does not
establish DD compatibility, timing safety, or independent security review.

### B18 compatibility and performance checks

Keep B17's transfer, trust and acceptance criteria. Exercise the DD
serial caller after an identity response. For each of gzip, Brotli,
deflate and Zstandard, deliver 103 followed by split final headers
and a chunked body, check the exact decoded bytes and headers, require
lease retirement, then check identity over a new connection. Replace
the last byte of a trust file of unchanged size. The next request must
fail before dispatch and close the old lease. Run
`python3 -B tests/dd/serial.py --profile fast` and repeat with
`--profile release`. These checks passed locally on the retained worker.

The [updated provider probe](docs/benchmarks/b18-provider.txt) repeats
the [B17 checks](#b17-direct-provider-gate) with a newer supplemental
standalone pair. The shipped provider passes in all six configurations.
Both direct profiles still reject the newer provider's feature and bulk
imports, including with wtime-aot 0.18.4. No 0.9.5 runtime comparison
is possible through those paths. Keep the primary toolchain pinned.

```sh
set -eu
mkdir -p build/b18/tools
(
  cd build/b18/tools
  curl -q -fsSL --proto '=https' https://github.com/mewhhaha/goose-to-wasm/releases/download/v2026.6-11/goose-to-wasm-v2026.6-11-linux-x64.tar.gz -o goose.tar.gz
  curl -q -fsSL --proto '=https' https://github.com/mewhhaha/wtime/releases/download/v0.18.4/wtime-aot-v0.18.4-x86_64-unknown-linux-gnu.tar.gz -o aot.tar.gz
  echo '03bb4290216171d92a93bb64f0231bc86b3941b0fdc831951495f32c4c0a9b20  goose.tar.gz' | sha256sum -c -
  echo 'ba500fc871c266666832b08ac325ab6297c5c53a407a7fda4908eeb366d796ad  aot.tar.gz' | sha256sum -c -
  tar xzf goose.tar.gz
  tar xzf aot.tar.gz wtime-aot
)
# Exit 77 means blocked. Never count that as provider support.
python3 -B tests/dd/provider.py --extra build/b18/tools
```

#### B18 selection and measurement

Wait for final headers before creating a decoder. Accept at most one
supported coding on responses with a body. Identity needs no decoder.
Drain body bytes buffered with the headers before reading again. Bound
wire and decoded bytes independently. Abort the selected reader on
drain or I/O failure and discard the provisional body. Preserve the
lease checks on every write and never retry after dispatch.

The DD worker builder in `tests/dd/native.py` uses `--wasm-outline` in
both profiles to share compiler-generated helpers. The staged server
has its own build flags. Check both surfaces. Repeat these commands
with `release` in place of `fast` after installing the pinned tools.

```sh
python3 -B tests/dd/routed.py --profile fast
python3 -B tests/dd/serial.py --profile fast
python3 -B tests/dd/js_fetch.py --profile fast
python3 -B tests/dd/combined.py --profile fast --vendored
python3 -B tests/dd/check_b17.py
```

[Repeat the three-arm measurement](docs/benchmarks/b18/README.md#reproduction).
Collect provider tag and AES counter timings only in separate instrumented
builds. Both spans must be positive and their sum must fit inside the
record-open time per request. Keep the full CA read and exact comparison.
The [selected worker](BENCHMARKS.md#b18-decoder-setup-and-record-costs)
cleared the regression guard. Stock retains the performance lead.

### B19 exact CA file comparison

Use the [vendored Linux context](vendor/goose-linux/runner/build.py)
for GL_HTTPS_VDSO, GL_HTTPS_SCRATCH and GL_FEATURES. Validate both the DD
emitter and the clock hook before staging. The [native regression](tests/dd/check_context.py)
checks distinct live pointers in a disposable test linker, exact EOF,
a second-chunk mismatch, repeated reads and the environment grant boundary
in both profiles. Production linkers contain no pointer comparison.

Keep the [B17 latency target](#b17-runtime-performance-target) for all
four workloads. Add a digest-checked [B18 control](tests/dd/b17.py)
via `--compare-b18`. Retain B17 replay through `--compare-routed`.
Require the actual stock DD curl.c worker and identical verified traffic.
[Commands and measured results](docs/benchmarks/b19/README.md) include
fast, release, first-command, warm and separately instrumented samples.

The trusted x64 [DD worker builder](tests/dd/native.py) registers
[dd_file_equal](integrations/dd/https_x64.goose) (with portable fallback
[file_equal.inc](integrations/dd/file_equal.inc)) in a disposable private
runner. Its memory64 interface takes an offset, length and owned Linux fd
as three i64 values and returns i64. Never expose this interface to
untrusted guests. The only caller supplies the fresh descriptor from
the existing granted directory, no-follow open and regular-file checks.
Keep the size bound of 1–1,048,576 bytes and the immutable atomic file
replacement contract. Compare only after the installed flag, directory,
leaf name and announced size match the prior source.

* Validate the descriptor range, 1–1,048,576 byte size bound, and the entire
  expected guest memory range before reading. The native x64 fast path uses a
  pre-faulted per-worker 64 KiB anonymous scratch buffer (`mmap`
  `MAP_PRIVATE | MAP_ANONYMOUS`, with lazy allocation fallback if startup
  mapping fails), direct `pread64` in chunks up to 64 KiB with `EINTR` retry,
  and CPUID-gated AVX2 (256 B/iter) / SSE2 (32 B/iter) exact byte comparison
  on public CA bytes only (the portable runner fallback in `file_equal.inc`
  retains the two zero-initialized 4 KiB word arrays using `sys_pread` and
  `guest_copy`).
* Return 1 only after every requested byte matches and a separate one-byte
  `pread64` at the declared length returns EOF (`0`, retrying `EINTR`). Any
  mismatch, extra byte beyond the declared size, or short read (`rc != chunk`)
  returns 0 and triggers the original bounded `read_extent` fallback through
  the **same** open file. Propagate negative errors (`-errno` from `mmap` or
  `pread64`). Reject any unexpected result, stat, open, close or read failure.
  Never accept metadata alone.
* A successful comparison still requires time validation. Reparse on a
  clock reversal or an expired snapshot window. Reject an invalid source
  before dispatch and clear the previous trust state. Keep every chain,
  hostname, usage, policy, cancellation and no-replay check. Other hosts
  retain the full original file reader. Signed publication always reads
  and verifies its own inputs through the existing managed path.

Run `python3 -B tests/dd/distro.py --profile fast` and repeat with
`release`. It checks the real binding through the direct executable,
including each tail length modulo eight, 64 and 128 byte boundaries,
page and 1 MiB boundaries, wrong extents, failed descriptors, exact byte
recovery and reparse across time boundaries. Change each byte near
both ends of the file individually. Also change matching bit positions
in two words within a 64-byte block and across block and page boundaries.
Every such comparison must report a mismatch. It checks the pinned Debian
bundle, loopback stock comparison and four-worker CA rotation. Retain
[B18 conformance](#b18-selection-and-measurement) and both installed
worker and persistent cost probes. The evidence checker must reject a
missing host check, inconsistent read counters, missing signature
checks or altered record counts. Independent review of the trusted
runner, fixed-buffer byte counts and compiler lowering remains required
before use outside this fixture.

### B20 public P-256 verification

The next target is fresh TLS in [all four matched cells](#b17-runtime-performance-target).
Qualify a provider independently before timing its use in a DD test worker.
Long term, require a reviewed direct provider that also addresses authenticated
record cost. A quicker public verification call cannot accelerate an already
authenticated connection or establish the safety of a production change.

[verify_provider.py](tests/dd/verify_provider.py) stages the public P-256
verifier from [bigmongoose 0.9.5](https://github.com/SorinS/bigmongoose/tree/5fa62c6577d1df4854e15cdd74c11fedf1a4b251)
in a separate module namespace. Verify the pinned commit and individual
source digests. Preserve the algorithms and tables. Map only the three
arithmetic ABI names in its CPU module from `gslc_` to the corresponding
`gs_` builtins of the pinned Goose standard library. The direct compiler
lowers `mul_wide`, `add_carry` and `sub_borrow` without a C shim. There
is no replacement for CPU detection or bulk AES-GCM. The
[B17 AES-GCM gate](#b17-direct-provider-gate) remains open.

After [tool setup](README.md#run-the-tests), install Debian
`python3-cryptography` (tested with 43.0.0-3+deb13u1) or use
`cryptography==50.0.0` for the independent oracle. Run both commands.

```sh
python3 -B tests/dd/verify_provider.py --profile fast
python3 -B tests/dd/verify_provider.py --profile release
```

The [native probe](tests/dd/verify_provider.goose) must match Python
integer arithmetic on 580 wide product, carry and borrow cases per
build, including noncanonical nonzero carry inputs. Run both the 0.9.1
and 0.9.5 verification APIs through the standalone and private DD native
linkers. Require 13 valid and 49 rejected cases in each build. Use
[RFC 6979 A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5),
fresh independent SHA-256, SHA-384 and SHA-512 signatures, wrong keys,
changed digests and signatures, malformed points, scalar bounds and
invalid lengths. Keep fixture signing keys in process only. The public
point and the raw fixed-size signature are the boundary of this probe.
The original DER parser, path checks and TLS state machine require
separate connection tests.

The [upstream implementation](https://github.com/SorinS/bigmongoose/blob/5fa62c6577d1df4854e15cdd74c11fedf1a4b251/ec.goose#L2026-L2039)
uses variable-time joint multiplication for verification on public values.
Keep evaluation explicit and isolated. No use for private operations,
key agreement or WebCrypto. Require independent input classification,
side-channel, algorithm, compiler and provider review, including the TLS
transcript, before any default change. Passing vectors demonstrates
interoperability on those inputs only.

#### B20 DD worker experiment

Only `--public-verify` in the [TLS tests](tests/test.py) and the DD
compare, serial, managed and distro tests, or `--compare-p256` in
[persistent.py](tests/dd/persistent.py), select the staged call site.
Check the X.509 source hash first. Keep 0.9.1 strict DER decoding, route
only P-256 with 32, 48 or 64 byte digests to the candidate, and propagate
failure immediately. All other inputs retain their original verifier.
Keep chain construction, host, usage, clock, signature scheme, AEAD,
key shares, response bounds, revocation, cancellation and no replay intact.
Keep the public verifier out of consumer defaults and ordinary builds.

For a fresh fixture handshake require one CA signature check and one
CertificateVerify. Require neither on a reused request in the same valid
lease. Trace the new joint multiplication separately. Keep the existing
B19 binary hashes, full CA source comparison, independent stock build and
[B17 decision rule](#b17-runtime-performance-target). Run
[all commands and check the raw logs](docs/benchmarks/b20/README.md).
The recorded fast reuse p95 failed the guard. Reject this trial for default
selection regardless of fresh performance. Independent review remains open.

### B21 setup cost and regression control

Use `--compare-b20` to rebuild the default worker at
`85f34d2092768967f43257693546664268cb207f`. It must have B19's binary
digests. Keep the 0.9.1 verifier in both arms. Retain the
[B17 decision rule](#b17-runtime-performance-target) and the signed
policy, expiry and no-replay gates. In a separate trace, check the
socket buffer setup time independently of end-to-end latency.
[Two matched runs](docs/benchmarks/b21/README.md) measured the setup
change and found regressions. Keep the archived trial out of normal
builds. Record Linux CPU steal alongside future comparisons on shared
hosts. Never subtract it from a sample or discard an unfavorable run.

### B22 and B23 compiler and setup trials

Rebuild the digest-checked primary control on every run. Compare
[the supplemental pair](docs/benchmarks/b22/README.md) with both public
verification choices, then [the combined setup and public verifier](docs/benchmarks/b23/README.md)
on the primary tools. Keep these changes in disposable checkouts.
Every trial must use the [B17 acceptance rule](#b17-runtime-performance-target),
one CPU for all clients and the server, separate first-request and
instrumented runs, and the same TLS and application assertions. Preserve
both profiles and record scheduling interference. Check the recorded
outcomes with `python3 -B tests/dd/check_b17.py`. All variants failed at
least one regression guard. None replaced the selected worker.

### B24 isolated provider clocks

Keep [provider timings](docs/benchmarks/b24/README.md) outside the
[B17 score](#b17-runtime-performance-target). Exercise one public
P-256 verification and one full TLS-shaped AES-256-GCM opening on
the same fixed public inputs as the independent oracle. Verify fixture
hashes, valid output, corrupt input rejection and Goose record erasure.
Run six rounds in rotating order, keeping the initial operation separate
and retaining all warm results. Abort on wrong pins, malformed or
incomplete evidence. Never time a partial or failed operation as a
successful one.

Extend the direct link probe with `--portable` to test 0.9.5's documented
software comparison switch in the calling harness. Keep every provider
source and CPU check unchanged. All six additional builds failed at
the CPU feature import. Preserve the [B16 requirements](#b16-fresh-handshake-guard-and-acceleration-boundary)
for a future supported backend. Independent review remains mandatory.

### B25 response reset and isolation

Check a long header and binary body, an empty reply and a shorter
response against stock on one authenticated lease in
[serial.py](tests/dd/serial.py). Retain owner, expiry and cancellation
checks. An optimization must preserve all bounds and reset every
per-response field. Unused capacity must never appear in a later reply.

The [same-owner trial](docs/benchmarks/b25/README.md) failed the release
guard on both 64 KiB tails. Keep the existing decoder construction.

### B26 hybrid offer cost

When benchmarking another key-share provider, keep the same complete
offers, fresh entropy, ServerHello selection, certificate policy and
record algorithm. Verify independent known answers, malformed inputs
and full verified handshakes with both X25519MLKEM768 and X25519.
Keep those interoperability checks separate from the B17 X25519 score.

The [archived ML-KEM trials](docs/benchmarks/b26/README.md) with
and without B20 public verification both failed the release guard.
Retain existing providers. Functional agreement gives no assurance of
side-channel safety or production fitness.

### B27 direct provider imports

Before relying on a new linker, inventory the actual `env.gslc_*` imports
and Wasm function types emitted for each provider, feature and bulk probe.
[The checked inventory](docs/benchmarks/b27/README.md) covers both direct
host modes with and without the caller's portable selection. A link
failure blocks the capability. Unreached link checks and unexecuted
vectors must stay visible. Keep B16 and B24 checks on future revisions.

### B28 staged DD launch and isolation

Check [both guests](tests/dd/combined.py) independently. A failed
isolation check blocks that guest's lifecycle. A normal test failure
must still leave the overall command unsuccessful even when another
guest passes. Stop on a subprocess timeout, signal or failed input
check. Keep the 3,000 ms partition and expiry grants. Attribute cold
start with [launch_profile.py](tests/dd/launch_profile.py) under the
ordinary signed grant. Verify two restored workers, the same response
on both requests, per-lane compile and initialization counts when
tracing, and joined shutdown. A [diagnostic launch](docs/benchmarks/b28/README.md)
cannot pass a missed lease or replace any B17 measurement.

### B29 same-request attribution

For paired B17 cost runs, measure the chain signature, CertificateVerify,
record seal and record open on each timed command. Check both signatures
on every fresh handshake and neither on serial reuse. Sum the four
disjoint spans before taking quantiles and subtract from that command's
elapsed time. Never add nested primitive clocks or label the entire
remainder as application time. Keep historical traces readable.
[The checked timing trial](docs/benchmarks/b29/README.md) and its
[tests](tests/dd/check_b17.py) require all summaries. Test the existing
CA reader at both sides of 8 KiB and 16 KiB, including partial words,
mutations, directory descriptors and a nonempty destination.

### B30 direct optimization check

Test only supported flags with synthetic public inputs. Check the
B24 control hashes, positive and negative verdicts and direct target
before comparing. Use separate disposable profiles and preserve guard
pages. [The isolated result](docs/benchmarks/b30/README.md) cannot
authorize a default or substitute for B17. Require a disjoint training
set and paired full-worker results before promoting any PGO setting.

### B31 portable verification and paired timing decision

The [portable trial](docs/benchmarks/b31/README.md) applies B20's
public-input boundary to the 0.9.4 API. That version uses no CPU
adapter. Preserve independent verification, issuer and transcript
checks, record handling and rejection on any invalid signature.

For a new trial against the selected B19 worker, put the two complete
wall logs in one directory as `release-wall.txt` and `fast-wall.txt`.
Run `python3 -B tests/dd/b17.py --gate DIRECTORY`. Both files must use
the same control revision, B19 or its identical B20 default. Require
distinct candidate binaries, the pinned stock transport and all B17
cells. Exit 0 requires all four release wins and all fast regression
checks. Exit 1 reports a measured miss and exit 2 invalid evidence.
This offline decision covers timings only. Verify tool and dynamic
library versions, source identity, behavior and safety independently.

### B32 cold launch with outlining

Use the [paired B28 controls](docs/benchmarks/b28/README.md#b32-outlined-server-build)
to distinguish executable size from time to first service. Keep the
original control hashes and run six pairs in alternating order. Require
both responses and joined retirement on each process. Keep authority
deadlines and the B17 warm path separate from this build comparison.

### B33 identical-build calibration

Measure noise by repeating the same B17 comparison with identical Goose
executable hashes, including the independent stock arm. Retain the same
sample counts, checks and scheduling. A calibration must be excluded from
the adoption decision. [The receive trial and calibration](docs/benchmarks/b33/README.md)
provide distinct rejection cases for a missed target and an identical build.

### B34 isolated provider linking

Use [single-operation probes](docs/benchmarks/b34/README.md) to
disambiguate the first link error of a full provider. Require exactly one
reachable provider import of the pinned type in each such module. Verify
the rejected symbol by name. Never execute synthetic helper modules.
Keep runtime vectors and their independent oracle on complete providers.
An unsupported link cannot count as a vector pass or a timed result.

### B35 driver attribution

Only the disposable B20 cost comparison may add [driver intervals](docs/benchmarks/b35/README.md).
Separate command processing, dispatch and response emission using shared
boundaries. Check the partition and compute residuals per request.
Preserve separate clocks for trust, setup, socket work, provider operations
and response handling. Never add nested clocks or report the outside
interval as pure IPC cost. Preserve all prior frame formats by default.

### B36 successor provider

[goose-crypto v0.9.9](docs/benchmarks/b36/README.md) is a test-only
candidate. Require the exact dependency closure and typed import set.
Test both record entry modes and public signature verification with the
same positive and negative inputs as the selected provider. Check every
unique capability separately. Never replace compiler barriers, synthesize
CPU flags or record a blocked vector as a pass.

### B37 trust file boundary

Any [host-side file optimization](docs/benchmarks/b37/README.md)
must preserve the granted directory, no-follow leaf open, regular
file checks, bounds, full-byte equality, EOF and rotation semantics.
Require a repeatable worker improvement before extending the host ABI.
The B37 trial missed both profile guards and remains unselected.

### B38 successor public verifier trial

Keep the [0.9.7 experiment](docs/benchmarks/b38/README.md) public-only.
Require exact sources, arithmetic checks, signature rejection tests
and direct conformance before considering timing. Track the cost
outside verification and record operations on the same exchanges.
Results on this version do not qualify the 0.9.9 compiler barrier or
AES-GCM paths. Stock leads all four cells and the trial misses the
fast reuse guard.

### B39 TLS setup costs

Use [the handshake trace](docs/benchmarks/b39/README.md) only on
the selected B20 comparison with driver clocks. Pin the prepared TLS
source before timing existing calls. Verify fresh setup and wipe on
every measured fresh exchange and their absence on steady serial reuse.
Charge each span once per exchange before computing medians. Keep
handshake shares inside ClientHello and traffic key installs separate
from both placeholder initialization and erasure. No secrets, branch
traces, alternate cipher or verification cache belong in the output.
Preserve existing executables and frame formats without the option.

### B40 whole-worker profile-guided optimization

For [training experiments](docs/benchmarks/b40/README.md), reproduce
the selected native hash from the same direct module and linker.
Train only on disposable loopback traffic with independent test keys
and separate bodies. Keep profiles local and temporary. Check both
binaries against rejection, cancellation and timeout fixtures before
scoring on a third certificate hierarchy. The measured candidate must
be compiled with profile use, without collection. Retain the selected
build on any failed guard. Require independent timing review.

### B41 direct guest settings

For [direct guest compiler comparisons](docs/benchmarks/b41/README.md)
hold the trusted DD linker, profile, crypto sources and B17 workload
fixed. Check guest and native hashes for duplicate settings. Test the
independent positive and negative provider vectors on each setting and
exercise TLS rejections, cancellation, timeout, truncation and serial
delivery on each distinct worker before scoring. Preserve the selected
build on any failed guard.

### B42 fixed groups for CA comparison

Check the [trusted file comparison](docs/benchmarks/b42/README.md)
against B19 on unchanged and modified public data. Keep its 4 KiB
read limit, memory checks, complete matching and EOF test. Preserve
the two worker profiles, the reference and the same B17 acceptance
criteria. No isolated time or CPU reduction qualifies a change if
the worker fails the wall latency guard.

### B43 combined worker confirmation

[The combined trial](docs/benchmarks/b43/README.md) must keep B38
limited to public P-256 verification. Check B33 private buffers and B42
full-file equality together under all four B17 workloads. Check the
same control, candidate and stock digests across CPUs, separately for
each profile and trace mode. Publish all rounds including failed
confirmation. Validate both 64 KiB charts from the raw wall samples.
Retain existing defaults on any failed guard. Require independent
review before any provider change.

### B44 native JS verifier qualification

Run [the staged fetch gate](docs/benchmarks/b44/README.md) with the
selected and explicitly requested public P-256 verifiers in both direct
profiles. Use the existing X.509 selector only inside the staged JS test
tree and a separate output name. Reject collisions and incompatible
prebuilt server options. Require the same D32 HTTP, DNS, WebCrypto,
cancellation and revocation outcomes. Keep D33 full-server and
B17 timing claims separate. No approved change to consumer defaults.

### B45 current-toolchain three-arm qualification

Re-establish an immutable [B17 control](tests/dd/b17.py) under the current
[direct compiler pins](scripts/toolchain.sh) (`goosew v2026.6-11`, `wtime-aot
v0.18.4`) at `e5e40fe13d184b8e16cd4feeb0001e05cb55cebd` via `--compare-b45`,
preserving all historical `B17`–`B44` digests and checks unchanged. Require all
four workloads to clear `tests/dd/b17.py --gate` (`>= 5/6` paired p50+p95 wins
and `<= 0.95×` vs stock, `<= 1.00×` vs control in release, `< 1.05×` vs control
in fast) alongside validated fused-AEAD `--costs --driver-costs` traces in
[docs/benchmarks/b45](docs/benchmarks/b45/README.md). Keep B19 exact full-file
and 1-byte EOF verification, B20 public-only verification, post-poll
authorization, cancellation and zero replay intact. Independent review in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains mandatory before changing
production defaults.
