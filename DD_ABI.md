# DD native HTTP and WebCrypto handoff

**Disposable registration only. Keep production on the existing providers.**
This boundary matches [goose-linux L59](https://github.com/mewhhaha/goose-linux/blob/2e6084b41c638944f69b9021bc09fec5c42e05e9/HOST_ABI.md)
and [DD ca6dff2](https://github.com/mewhhaha/dd/tree/ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae).
L59 registers the three encoder imports when its pinned codecs checkout
is present. The baseline leaves eleven imports. This is an ABI
reference pin only. [The restored server](tests/dd/combined.py) retains
its own tested Linux, codecs and SQLite source pins.

Each `env` parameter word is i64. A byte slice is an address followed
by a byte count in the caller's memory. Check ranges and lengths before
borrowing. Never queue a pointer, socket number, cryptographic context or
local object handle for interpretation by another process. Keep these
imports out of untrusted guest linkers.

## HTTP ownership

| Import | Words | Returns | Owner and integration |
|---|---:|---|---|
| http_authority | 4 | i64 | DD policy caller uses the transport URL parser. Write host and effective port or return −1. |
| http_perform | 11 | i64 | Outbound worker accepts method, URL, header lines, body, timeout ms, redirect cap and slot. Return status or −1. |
| http_size | 1 | i64 | The same worker reports the exact length of a completed result component. |
| http_take | 3 | void | The same worker copies to the exact caller destination and consumes the component once. |
| http_cancel_set | 2 | void | DD scheduler controls one of 16 slots. Linux carries the wakeup across processes. |
| http_close | 0 | void | The individual worker retires its TLS state and closes its socket before join. |

Use the existing typed integration at the DD call sites in a disposable
build. [stage.py](tests/dd/stage.py) retains DD's `allowed_destination`,
JSON boundary, worker loop and completion ownership. The following
pieces work together in the staged managed path.

1. Keep DD's allowlist before dispatch. Use [client::authority and
   endpoint](integrations/dd/adapter.goose) for both policy and transfer.
   Require a valid destination buffer, reject userinfo and unsupported
   forms, and keep `follow: false`. Never swap in a more permissive parser
   after policy approval. The managed route is loopback HTTPS with a
   canonical authority and explicit path. General DNS, proxy routing,
   HTTP and redirect following are outside this evidence.
2. Allocate one `https::Client` and [ddtcp::Lease](integrations/dd/tcp.goose)
   per worker. Call `ddtcp::assign` with the scheduler's realm, policy
   head, rules and exact previous receipt. Use `client::dispatch` with
   DD's typed Request and Response. Keep [trust and routing](tests/dd/host.goose)
   on the trusted side. Maintain signed generation, certificate chain,
   hostname, usage, time and CA checks even with warm connections. Reject
   new work on watch loss. The fixture uses a fixed physical route and
   private test roots. Never ship those settings.
3. The typed path writes directly into worker-owned Response buffers. It
   bypasses the three native sink calls in staged sources. If preserving
   the native ABI, drain components 0 effective URL or error, 1 raw headers
   and 2 decoded body even on failure. Test exact lengths, one consumption,
   stale indices and worker isolation against DD's curl.c. Do not publish
   a partial error body. Stock may retain partial bytes on transfer error.
   Typed fetch behavior alone cannot establish native sink parity.
4. Linux owns the process lifecycle, event descriptors and wakeups.
   Wire the [slot events](tests/dd/slots.goose) and D24 generation watch
   into every queued and blocked operation. Only the scheduler clears a
   cancellation when assigning a retired slot. Reject stale serials and
   cross-realm receipts. The stock negative slot disables its progress
   callback. The managed scheduler requires a valid slot. Never turn
   invalid managed slots into uncancellable requests.
5. Complete or discard exactly once on the originating realm. Use
   [the receipt mailboxes](tests/dd/managed_queue.goose) to confirm
   delivery before reuse and require `ddtcp::release` before worker exit.
   Keep the 64 KiB shared packet limit and 61,440-byte result cap in this
   queue. The separate incremental public route has different ownership.
   A large JS response still needs a bounded consumer delivery contract.
   A trusted operator may select stock before dispatch. Never retry on
   policy failure, cancellation, partial output or a TLS error.

## D28 registered HTTP experiment

[Registration](tests/dd/register_http.py) replaces the six declarations at
their typed call sites in a disposable DD tree. It installs no general Wasm
imports. The original platform wrapper still drains every sink. The
[owner](integrations/dd/http_owner.goose) handles one assignment at a time,
releases its connection even on success, retires each sink in order and
drops the local trust cache on worker close. Fresh connections avoid
depending on a reusable DNS decision or a receipt from a previous job.
The parser captures bounded raw status and header blocks on request so
DD selects final headers itself. Queue payload, rules and return bytes
are capped at 57,344, 4,096 and 61,440 respectively.

The [private experiment](tests/dd/full_http.py) runs L59's SQL, encoder,
guest, compiler trace and exact Wasm import checks. It inserts this
registration after the encoder installation. In the D28 HTTP-only
negative control exactly the five EVP functions must remain unresolved.
A full ELF or any diagnostic drift fails that control. The D39 private
gate instead requires a complete link and admitted persistent server.
The smaller [JS fixture](tests/dd/js_build.py) also configures the
owner after supervisor admission. It selects DD's ES isolate, real web runtime, fetch and
cancellation bridge, queue and delivery branches. Test signal hooks
invoke fetch and report the resulting JS values. Other native operations
are excluded. This exercises a real promise through the worker pool,
without claiming a running full server or arbitrary worker support.

Run from this repository with [the test toolchain](REVIEW.md#reproduction).
Use local histories containing Linux L59 above, codecs
`95ad733dc568297299f85fda188fe53e69a72ba6` and SQLite
`8fa7fe63c8d2020500cadd0c72423470145920b8`. The private experiment
uses L59's own pinned tools. The required JS run uses the HTTPS pins.

```sh
set -e
for p in fast release; do
  python3 -B tests/dd/js_fetch.py --profile "$p"
  status=0
  python3 -B tests/dd/full_http.py --profile "$p" \
    --sources ../goose-linux ../goose-codecs ../goose-sqlite || status=$?
  test "$status" = 77
done
```

[D29](SPEC.md#d29-js-cancellation-and-delivery-fences) covers resolver
and TLS rejection, real queued and active abort, result bounds and joins
in the same JS run. Retain the absolute deadline in the DD slot as well
as the worker task. Pausing the scheduler while the worker completed a
response previously delivered a stale 200. The deadline check at return
dequeue now yields a timeout. A successful transfer alone cannot prove
the JS scheduler delivered it on time.

Status **77** means blocked with the expected unresolved operations.
Actions runs the JS subset and D27. It reports the private step as
unrun. Never expose the signing, DNS or socket configuration to JS.
Production requires an admitted launcher, independent trust, time and
durability, resolver and egress review, complete server tests and the
[security review](REVIEW.md).

## WebCrypto ownership

DD's synchronous WebCrypto executor owns these five operations. Linux
must keep memory and execution local to that executor. A separately
reviewed WebCrypto provider must satisfy both DD's platform wrapper and
its native provider contract. The result is i32 boolean in every case.

| Import | Words | Arguments in order |
|---|---:|---|
| evp_digest | 5 | hash ID, input, output |
| evp_hmac | 7 | hash ID, key, input, output |
| evp_gcm | 12 | encrypt, tag bytes, key, IV, additional data, input, output |
| evp_pbkdf2 | 8 | hash ID, rounds, key, salt, output |
| evp_hkdf | 9 | hash ID, key, salt, info, output |

Preserve digest IDs 1–4 for SHA-1, SHA-256, SHA-384 and SHA-512, exact
digest and MAC lengths, signed-int bounds at native conversions, positive
PBKDF2 rounds and HKDF extract and expand. DD's wrapper additionally
rejects SHA-1 for HKDF and limits derivation size. Its GCM wrapper
permits 4, 8 and 12–16 byte tags. The underlying native function accepts
4–16. Require 16 or 32 byte keys, 12 byte IVs, appended tags, exact output
sizes and no plaintext release before authentication. Clear tentative
output on failure. Require independent known-answer, malformed-input,
resource-limit and native-equivalence evidence. Never repurpose TLS record
helpers as a WebCrypto provider. No substitute or dummy provider is included.

## Reproduce D27

Use [the pinned toolchain](REVIEW.md#reproduction). Run each command with
the private Linux history containing the L59 commit.

```sh
python3 -B tests/dd/dd_abi.py --profile fast --linux ../goose-linux
python3 -B tests/dd/dd_abi.py --profile release --linux ../goose-linux
```

Each returns **77** only on the expected blocker. The [probe](tests/dd/dd_abi.py)
checks the private HOST_ABI table and pinned full-link inventory, extracts
the actual declarations from the verified DD archive, and compiles one
direct Wasm64 module per import. Both the original x64 linker and the
trusted scheduler linker must reject the exact signature without producing
an executable. No probe is executed. Unexpected success or diagnostic drift
requires re-evaluation. CI uses `--manifest` and explicitly reports that
the private Git comparison was omitted. A green blocker check establishes
neither a successful full link nor runtime behavior.

## D30 Stock WebCrypto reference

Run `python3 -B tests/dd/evp_reference.py` with GCC and libssl-dev on
Debian 13. The test verifies the DD archive and both source digests,
builds a separate [native reference executable](tests/dd/evp_oracle.c)
against the unmodified DD crypto.c, and checks the loaded OpenSSL version.
Supported reference package builds are 3.5.7-1~deb13u3 and
3.5.10-1~deb13u1. The active CA store comparison retains its own stricter
image pin. D31 below lists the supported direct subset.

| DD wrapper operation | Import | Stock evidence |
|---|---|---|
| 1–4 SHA-1, SHA-256, SHA-384, SHA-512 | evp_digest | FIPS SHA examples for abc, exact sizes and unknown ID |
| 5 HMAC with IDs 1–4 | evp_hmac | RFC 2202 and RFC 4231 test 1, short outputs |
| 6 AES-GCM seal and 7 open | evp_gcm | NIST zero block with 128 and 256 bit keys, truncated tags, modified tag with AAD and cleared output, key/IV/size errors |
| 8 PBKDF2 | evp_pbkdf2 | RFC 6070 SHA-1 with two rounds, zero and overflowing rounds |
| 9 HKDF | evp_hkdf | RFC 5869 A.1 SHA-256, unknown hash |

These are compatibility vectors, including legacy algorithms and tiny
round counts. Never infer deployment policy from them. The wrapper
uses little-endian u32 lengths, restricts both KDF outputs to 1–1,048,576
bytes and further caps HKDF at 255 digest blocks. Require independent
wrapper framing, rejected parameter combinations, remaining KDF variants,
work bounds, side-channel and memory review before registering any provider.
No stock process is reachable from a worker.

## D31 Bounded WebCrypto provider

The disposable [source registration](tests/dd/register_evp.py) binds the
five calls at their typed DD call sites. It retains the pinned little-endian
payload decoder and tightens output checks before resize. There are no new
Wasm guest imports. [The provider](integrations/dd/evp.goose) uses the
Bigmongoose v0.9.1 at `2ce0e03cbd2322657769d9fa361d95b899f60367`
with a [staged GCM verifier](scripts/gcm-tag-size.patch).

| DD call | Existing primitive | Accepted contract |
|---|---|---|
| evp_digest | hmac.goose hash_bits | IDs 1–4 for SHA-1/256/384/512, exact output size |
| evp_hmac | hmac.goose hmac | Same IDs and sizes, raw key |
| evp_gcm | gcm.goose gcm_encrypt and gcm_decrypt_with_tag_size | 16 or 32 byte key, 12 byte IV, appended 4, 8 or 12–16 byte tag, explicit direction 0 or 1 |
| evp_pbkdf2 | kdf.goose pbkdf2 | Same IDs as digest, positive rounds, total blocks times rounds ≤16,384, total blocks times salt bytes ≤262,144 |
| evp_hkdf | hmac.goose hkdf | SHA-256/384/512, ≤1,024 info bytes, at most 255 output blocks |

Require ≤65,536 input frame bytes and 1–16,320 bytes of derived output.
Reject excessive work, never truncate or reduce requested rounds. This is
a resource ceiling for a synchronous compatibility experiment. It is
unsuitable for production password derivation. No SHA-1 policy endorsement.

Use the [WebCrypto AES-GCM sizes](https://www.w3.org/TR/webcrypto/#aes-gcm-operations)
selected by DD. The caller specifies the expected length in bytes independently
of the wire data. Seal appends the leading bytes of the full tag. Open checks
the entire requested prefix before decrypting and clears output on failure.
An authenticated empty plaintext is distinct from failure. The default verifier
used by TLS continues to require all 16 bytes.
Short tags are for compatibility. Applications using 32- or 64-bit tags must
account for the usage restrictions in [NIST SP 800-38D, Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).
The stateless provider cannot enforce per-key usage limits across calls.

The isolate owns each key for the duration of the call. No cache,
worker dispatch or key handle is created by the provider. Clear previous
results before decoding and overwrite owned scratch and rejected output.
Check the trusted watch and monotonic deadline before and after computation.
Cancellation discards results. It cannot interrupt the pinned primitives
mid-call. The bounds limit one invocation, not cumulative isolate CPU.
The JS heap, transient compiler copies, primitive internals, register
contents and physical erasure remain outside this evidence. Independent
provider, allocation, side-channel and key lifetime review remain mandatory.

Run with the HTTPS toolchain on Linux x64.

```sh
python3 -B tests/dd/evp_reference.py
python3 -B tests/dd/evp.py --profile fast
python3 -B tests/dd/evp.py --profile release
node tests/dd/evp_vectors.mjs > build/regenerated.json
cmp tests/dd/evp_vectors.json build/regenerated.json
```

The generator requires Node v24.22.3 with OpenSSL 3.5.9. Both direct
profiles consume its digest-pinned public vectors offline. Generation
is a separate local reference check. D30 tests only DD's stock C provider.
D27 and D28 remain negative controls for builds omitting registration.

## D32 JS and full native registration

[The registration](tests/dd/register_evp.py) adds no general guest ABI.
The trusted scheduler passes the generation watch at isolate startup.
An unarmed scheduler passes −1, denying all op 13 calls. Inputs and
outputs stay local to the synchronous isolate. No key is put on an
HTTP or JS scheduler queue. A turn admits at most 32 bridge calls
within one second of the turn start, including error attempts at the
provider. Check the watch and absolute deadline before decoding, after
the primitive and before releasing the encoded result. Discard raw
buffers and the adapter's base64 copies after use. The ES VM still owns
the original strings and CryptoKey bytes.

The staged JS wrapper checks the 65,536-byte payload before encoding and
rejects nonintegral or oversized iterations and non-byte-aligned or
oversized bit lengths before DD's integer conversions. Excessive work or
unsupported parameters fail without retry. DD maps a null bridge reply to
OperationError. Key access and unsupported algorithms retain DD's own
InvalidAccessError and NotSupportedError paths. This covers the named
operations only. Random generation, all WebCrypto specification coercions,
untrusted worker deployments and cumulative resource policy for a service
remain outside the contract.

Use the same sources as D28. The HTTP-only run must still return 77.
With both providers selected, require zero unresolved DD imports and
the actual full static ELF executing its usage path.

```sh
set -e
for p in fast release; do
  python3 -B tests/dd/js_fetch.py --profile "$p"
  python3 -B tests/dd/full_http.py --webcrypto --profile "$p" \
    --sources ../goose-linux ../goose-codecs ../goose-sqlite
done
```

The first command uses the real DD JS runtime subset with fixture signal
hooks. The second retains L59's compiler trace, Wasm signature checks,
static ELF audit and separate registered SQL/KV/encoder probe. It launches
the full server with an empty environment and `--help`. This exercises
argument parsing only. It cannot demonstrate live server storage, deployed
JS execution or an authorized production startup.

[B44](docs/benchmarks/b44/README.md) repeats the staged JS cases
with an explicit test-only public P-256 verifier. Add `--public-verify`
to the JS command above. It cannot be combined with `--registered`.
Signing, the signed trust grant and WebCrypto remain unchanged.

## D33 Full server JS exercise

Use the same private histories and pinned tools as D32.

```sh
set -e
for p in fast release; do
  python3 -B tests/dd/full_http.py --webcrypto --exercise-js --profile "$p" \
    --sources ../goose-linux ../goose-codecs ../goose-sqlite
done
```

This additional [instrumented build](tests/dd/full_js.py) retains DD's
server, JS engine, scheduler branches, HTTP and WebCrypto registrations.
It adds a test entry selected by a dedicated argument marker and the
fixture descriptor layout. The marker selects the harness only. The
launcher still requires disposable D21 admission, signed policy and a
live generation watch. The harness launches the checked static
`native.elf` with an empty environment, runs the same [D32 JS
cases](tests/dd/js_fetch.py) through the full isolate and bridge, and
requires joined children, including after revocation. The separate
D32 build omits the entry and observation hooks entirely.

The test injects JS signals and reads results through fixture op 90.
It does not load worker code from a production deployment, serve public
traffic, open a live DD storage cluster or provision a production broker.
L59's SQL/KV and encoder probe remains a separate executable. The
private source comparison and both full builds are mandatory local
evidence. CI uses the smaller public-source JS selection. Never ship
the test entry, observer, fixture roots or resolver.

## D35 Owner checks

The D32 and D33 selectors include [crypto_owner.goose](integrations/dd/crypto_owner.goose)
in DD's isolate scheduler. DD supplies the slot, realm and instance at spawn.
An internal request on the existing queue carries only those integers.
The native JS bridge rejects JS attempts to select the reserved operation.
An armed scheduler must confirm the exact live tuple twice for a successful
result. An aborted slot gets DD's empty reply. A retired slot cannot pass
the second check even if computation started while active. Keep checking
the generation watch and deadline locally, including after the second wait.
DD serializes host calls per isolate. Do not multiplex this answer queue or
reuse a slot without its completion drain and join.

These checks authorize the one-shot operation at the scheduler decision
point. They do not interrupt running primitives, erase JS heap copies or
retract previously delivered data. They add two scheduler calls. Review
starvation, queue failure, cancellation and call cost before broader use.
The D32 launch also checks slot bounds, mismatched identities, retirement
and shutdown. D27's unregistered imports still have to fail.

## D36 Native module and service comparison

Run the D33 command above in both profiles. It requires Node v24.22.3
with OpenSSL 3.5.9 on PATH. Run `node tests/dd/realm_stock.mjs` to
inspect the independent results. Both runtimes use the same
[worker source](tests/dd/realm_worker.mjs), public test bytes, Request
and Response interface. Node imports two module instances and forwards
a fresh Request to the second. DD uses its native service binding, JS
queues and separate worker processes. No stock provider runs inside the
candidate. The harness checks each reply against the live stock result.

| Check | Required outcome |
|---|---|
| Digest, HMAC sign and verify, PBKDF2 | SHA-1, SHA-256, SHA-384 and SHA-512 match. A changed MAC fails verification. |
| HKDF and PBKDF2 | Compare deriveBits and raw export of derived AES-128 keys. HKDF uses SHA-256, SHA-384 and SHA-512. |
| AES-GCM | 128- and 256-bit keys, 96-bit IV, 128-bit tag, binary AAD and plaintext match. Wrong AAD or tag rejects. A 96-bit tag is also accepted. |
| Common errors | MD5, wrong key usage, 127-bit tag, short ciphertext and zero iterations reject with the same exception names. |
| Intentionally narrower | Node accepts a 16-byte IV and HKDF SHA-1. The candidate must reject each with OperationError. |
| Service boundary | A nonextractable key serializes to an empty object. The receiving worker rejects it and a prototype lookalike with TypeError. Its own key remains usable. |

[The native driver](tests/dd/realms.goose) calls DD's prepare, load and
publish functions and the real service handler. It uses a test signal for
the initial Request. The slot budget is three, with two active workers
and one candidate. Checked observations per policy epoch include the
following.

- The source buffer is overwritten after import. Keys retain the original
  identity across calls. Separate workers sign the same bytes differently.
- Abort at the first scheduler confirmation with another call queued.
  Join and reacquire the same slot and deployment with a new instance.
  Reject stale and cross-worker tuples. A read starts empty.
- Queue work on all three slots and require reservation to fail. Reject
  a packet exceeding the outstanding byte budget. Check queues, bytes,
  pins, service requests and transfers after each drain.
- Hold the second confirmation for an actual HMAC, publish version two,
  then release the check. Both that invocation and the next queued
  invocation must report HMAC OperationError to the internal observer.
  An absent response alone would miss a stale computation.
- Republish version one through the same loader. Deployment generations
  advance 1, 2, 3 with new realms. Each starts empty. Repeat the service
  test and check 27 external replies, no extras and no DNS or TLS.
- Drain the supervisor before running again under signed epoch 11.
  Reject a subsequent attempt to activate epoch 10. A worker rollback
  never authorizes a policy rollback.

The module revisions differ by a source comment and deployment ID.
This verifies in-memory publication and reloading of the original source.
The exercise does not call the storage-backed deploy or rollback API,
transport a JS object reference across processes, or prove heap erasure.
The service protocol carries bytes. There is no transferable native key
handle. Read [the review checklist](REVIEW.md) before extending this scope.

## D37 Companion socket probe

Repeat D33 with the additional selector below. Keep the ordinary
registered KV and encoder tests as a separate required run.

```sh
set -e
for p in fast release; do
  python3 -B tests/dd/full_http.py --webcrypto --exercise-js --sockets \
    --profile "$p" --sources ../goose-linux ../goose-codecs ../goose-sqlite
done
```

Use the same L59 source archive, full static link, compiler trace,
Wasm import checks, JS module tests and supervisor gates. L59 requires
a successful link for the disposable socket probe.
The registered provider path still requires a successful native link
and zero unresolved imports. The extra switch selects Linux's own
socket and grouped Memory tests in the **separate** registered guest.
Only the disposable guest receives writable fixture directories.
DD's full CLI and JS runs retain their existing permissions.

Linux drives normal, reset, half-close and worker-loss cases against
real loopback sockets. Its independent reference checks SQLite state,
restart, WAL and integrity, including grouped Memory delivery. No step
routes JS WebCrypto through the storage guest. These results cannot
prove persistent key isolation, live control-plane rollback, arbitrary
concurrent storage access or whole-device crash safety.

## D38 Shared persistent native gate

Use the D28 private histories above and Node from D36.

```sh
set -e
for p in fast release; do
  python3 -B tests/dd/full_http.py --webcrypto --exercise-js --persist \
    --profile "$p" --sources ../goose-linux ../goose-codecs ../goose-sqlite
done
```

Use the Linux L59 positive linker contract directly. Replace only its
HTTPS installation and JS test calls to exercise this checkout. The
HTTP-only control retains L59's exact negative signature comparison.
Keep Linux's original persistent selector, authenticated deploy and
admin rollback routes, executor drain and listener ownership. Require
two distinct versions and successful warm deployment under gzip load,
restart, reset during rollback, recovery of the first version, and
stock SQLite checks of copies of the stopped control and cache stores
with their WALs. Require the full D36 suite on the same static ELF.
These two invocations exercise separate processes. They alone cannot
prove that a persisted JS deployment can call HTTPS.

## D39 Persistent JS worker

Run D38 unchanged. After Linux's warm Scriptw suite the same server
ELF runs [the deployed JS module](tests/dd/deployed.mjs) via DD's normal
public listener and private authenticated API. No test signal dispatches
a request in this stage. [The launcher](tests/dd/deployed.py) uses the
existing disposable supervisor and 16 cancellation descriptors. The
[registration](tests/dd/register_store.py) consumes D33 admission before
DD initialization, adds the watch to the poll set and appends DD's
ordinary server flags after the launcher arguments. Only this disposable
server gets a writable temporary directory with the public signed bundle
and its own databases. The policy signer and authority state remain
outside it. Linux L59 supplies initialization, executor retirement, socket
ownership and independent stock database checks. The staged JS and HTTP
children detach inherited server sockets through that same registry.

D42 requires [the signed table](#d41-authenticated-worker-assignments)
on this selector before DD restores any workers. Validate the exact
source (1–65,536 bytes), serialized configuration (1–4,096 bytes),
worker name and rules before JS initialization on deploy, rollback and
restore. Accept permanent JS with empty assets and modules, no asset
header bytes and exactly the closed fixture rule. Recheck the watch,
signed validity window and clock sample after initialization. DD already
owns the active entry, so store its policy ID there. Confirm the current
name, realm, isolate instance and active policy for WebCrypto and HTTP.
No JS value or private command supplies a policy number. The supervisor's
row 7 check never acts as an implicit assignment.

The transfer carries its policy ID to the verifier. DD's separate instance
ID owns cancellation and delivery. On replacement cancel the previous
instance's active transfers and abort its heap at DD's publication boundary.
Keep DD's storage lookup, validation, active pointer update and recovery.
The signed snapshot is fixed for the process lifetime. The TLS adapter
also compares the managed file on each request. No signer key is given
to DD. A production controller must authenticate the manifest issuer,
serialize updates with the authority and reconcile in-progress SQL commits
after a crash or withdrawal. A watch check cannot make independent stores
atomic.

1. Reject a wrong token. Deploy the first JS version. Derive a
   nonextractable HMAC key with HKDF. Check a fresh heap, sign across
   requests and compare the verified gzip response, digest and MAC with
   Node. Reject address drift, bad signature, expiry, EKU and SAN.
2. Keep the first key after denied name, code, asset, configuration and
   egress changes, and after HTTP 503 for an oversized
   deployment. SQLite at this pin rejects records needing overflow pages.
   Deploy the second version and verify new bytes and a new key.
3. Stop, check copies with stock SQLite, restart and verify the second
   version with no retained key. Reject a bad token and a rollback whose
   worker name disagrees with the historical row.
4. While a POST awaits its final response byte, roll back through
   `/v1/admin/rollback`. Require the original deployment ID, upstream
   closure, HTTP 500 for the old stream and no replay. Verify a fresh
   first-version heap, stop and inspect the database again.
5. Restart on the original route. Revoke the supervisor with another
   partial response. Require both sockets closed, all children joined,
   no late DNS or TLS connections and unchanged history.

This is process restart on Linux x64 with bounded local inputs. The
fixture provides no evidence of general SQL support, real host trust,
hostile rollback resistance, physical durability or production readiness.

## D40 DNS answer policy

[D32](#d32-js-and-full-native-registration) and
[D38](#d38-shared-persistent-native-gate) include these checks. Use
RFC 1035 sections 4.1 and 4.2.2 for message layout and TCP framing.
The fixture asks one non-recursive IN A question. The host supplies
the exact absolute wire question, transaction ID and address pins.
The [pure parser](integrations/dd/dns_answer.goose) requires an exact
question echo, authoritative untruncated success with no other flags,
no authority or additional records, and one to eight complete IN A
answers in a packet of at most 512 bytes. The name must be an exact
literal or a two-byte pointer to the question. Ignore TTL because each
assignment resolves again. Reject any other owner, unpinned address,
truncated field, inconsistent length or trailing bytes within the frame.

Validate every record before committing the address. With multiple
trusted pins, prefer the first configured pin present in the answer
regardless of answer order. The pure test uses documentation addresses
only. It checks both preferences, every truncated prefix, empty and
misaligned pin lists and no partial writes. The live adapter supplies
**only 127.0.0.1**, checks the physical address and assigned port again
before connecting, and retains fixture.test for SNI and verification.
No user-supplied pin or alternate route is accepted.

[Independent Python frames](tests/dd/dns_cases.py) add 39 denials to
the existing transaction, question and malformed-answer tests. Cover
mixed answers in both orders, aliases, IPv6, wrong class, pointer
loops, link-local, private, multicast and other unassigned addresses,
invalid frame lengths and positive TTL followed by address drift.
Require a subsequent successful POST. The deployed JS stage also
checks a positive TTL and a mixed response on the public route.
No test contacts a non-loopback address.

The parser assumes an already validated question from the trusted host.
This is a pinned authoritative subset. Recursive service, general name
compression, CNAME traversal, IPv6 connections, DNSSEC, OS lookup, proxy
routing and automatic discovery of safe public destinations remain out
of scope. A public resolver policy and production address provisioning
require independent review. Do not infer routability from these tests.

## D41 Authenticated worker assignments

The existing publication verifier accepts `DDCAv02\n` alongside v1.
Use the same signer, signature over the whole message, exact external
digest, epoch, times, count, ordered policy IDs, rule bytes and appended
CA bundle. For v2 append these fields directly after each row's rules.

| Field | Encoding |
|---|---|
| Worker | One byte length followed by 1–63 lowercase ASCII letters, digits or internal hyphens. Unique across the table. |
| Approved releases | One byte count followed by 1–8 distinct 32-byte digests. |

Compute each release digest as SHA-256 of the eight bytes `DDJSv01\n`,
then the 32-byte SHA-256 of the exact JS source and the 32-byte SHA-256
of DD's serialized configuration, concatenated in that order and hashed
together. Keep configuration field order. Changing either input requires
an approved release. The signature also binds the worker name and the
exact egress rules to that row. Require canonical increasing positive
policy IDs and at most 16 entries. Validate every row before committing,
including rows outside the admission probe. The fixture retains policy
7 with the original exact route as its supervisor admission check.

The [independent generator](tests/dd/assignments.py) uses Python and
OpenSSL on disposable keys. The verified snapshot retains assignments
only after the complete signature, time and CA checks. Version 1
continues to support the earlier transport tests without granting
persistent JS authority. This wire format is experimental. Real signer
provisioning, metadata provenance and key rotation need separate review.

## D43 Concurrent persistent publications

Run [D38](#d38-shared-persistent-native-gate) in both profiles.
[The lifecycle driver](tests/dd/store_cases.py) runs D39 and then D43 in
fresh disposable directories against the same complete native executable.
No separate control writer participates. L59 installs its normal server
and storage initialization and the private listener still checks DD's
bearer token. Send two authenticated requests with their last body bytes
held behind a barrier. Both clients can be outstanding together. The
event loop serializes publication, with no promise about the winner.

The disposable registration reports each successful queue submission on
stdout as five integers (policy epoch, policy ID, isolate instance, active
count and transfer sequence). This observes insertion into DD's existing
bounded queue. It never drives submission or unlocks a worker. Require
every observation in order and no extra bytes at shutdown. Count open
posts at a loopback TLS peer, check the body and headers, and check the
DNS and TLS listeners for unexpected connections through join. The two
signed workers have distinct IDs and release sets. Both are restricted
to the same approved endpoint. Swapping IDs is observable even with
identical allowed rules.

1. Deploy alpha and beta simultaneously. Start with empty key state,
   import different nonextractable HMAC keys and compare signatures over
   test and decoded gzip bytes with Node running the same
   [small handler](tests/dd/retained.mjs). Deny a valid release presented
   under the other worker's name and a cross-worker historical ID.
2. Hold four beta POSTs after dispatch. Require a fifth queued alpha job.
   Replace alpha. Require its old HTTP stream to fail, no fifth DNS or TLS
   connection, and all four beta replies with the original beta key.
3. Interrupt both workers during partial responses with overlapping alpha
   rollback and beta deployment. Require both sockets closed, both streams
   failed, distinct replacement instances, fresh key slots, correct
   signatures and stock SQLite agreement on every active and historical
   ID, worker, source and exact configuration. Race two alpha rollbacks
   with both workers busy. Accept either serial outcome only if the
   public version, independent stopped database and restart agree.
4. Rotate the signer while suppressing the authority notification.
   Require the old guard and all observed children to exit by the
   three-second lease plus two seconds for join. Deny competing admission
   before explicit retirement, the spent receipt and the old generation.
   Restore only beta from the same database under a beta-only policy.
   Require alpha HTTP 404 and denied publication, with its SQL row intact.
5. Authorize both again with swapped policy IDs and a narrower release
   set. Deny old releases on deploy and rollback. Check both current
   keys and HTTPS responses. Revoke with four active and one queued job.
   Require join within two seconds, no client completion, no replay and
   denial of reactivation. Reopen stopped database copies without the
   shared index and recheck history.

### Limits of this gate

The larger D39 module still runs with two stored releases. A third
similarly sized release failed with HTTP 503 on this SQLite pin. D43
uses a 715-byte handler plus one version declaration per release so
four rows fit. It also submits a signed larger release after two small
rows, requires HTTP 503 and verifies both original keys and unchanged
history. D39 separately requires an oversized individual record to fail.
The staged provider does not establish general page splits, overflow
payloads, cross-process concurrent writers or an unlimited history.

The fixtures use public input bytes and private temporary files, a
disposable signing authority and local time peer. Queue observations,
process exits and stopped-copy checks are local evidence only. The
isolates run trusted test modules. Cross-tenant security, hostile code
containment, crash atomicity across the broker and DD database, whole-host
suspension, physical durability, external fencing, real resolver and
trust policy, production performance and independent review remain open.

## D44 Interrupted SQL selection and runtime publication

Use [D38](#d38-shared-persistent-native-gate) with both profiles.
[The persistent entry point](tests/dd/store_cases.py) runs D39, D43
and these cases in separate directories against the same native server.
[The registration](tests/dd/register_store.py) adds two test pauses to
the existing authenticated deploy and rollback handlers. Only the
disposable launcher selects a pause. There is no HTTP or JS command to
continue it. The wait ends on watch loss, process termination or a fatal
test timeout. Normal launches only perform the authorization checks.

| Pause | Exact location | Required result on recovery |
|---|---|---|
| Prepared | After DD initializes the candidate JS heap, before calling the control store | Prior active ID and history only |
| Selected | After successful `ctrl_save_deployment` or `ctrl_rollback`, immediately before `rt_publish_worker` | New active ID in SQL. A deploy adds exactly one release. Rollback adds none. |

Check the generation watch, authority sample and signed snapshot before
selection and again before publication. If withdrawal is observed, retire
the candidate and prevent further admission in the same event-loop turn.
A client receiving DD's conflict response gets HTTP 409 with
`retryable=false`. The post-selection error calls for reconciliation.
A disconnect can conceal the SQL outcome. Never infer failure from a
missing response, automatically retry a POST, or select an older release.

Restart only under a fresh confirmed grant. Restore the exact active
SQL row if its name, source, configuration and rule bytes are authorized
under that grant. Otherwise leave the route unavailable, even if the
policy allows a previous release. Reauthorize that active row explicitly
to restore it. Do not copy a key, receipt or response into the new heap.

### Local acceptance

1. Use two overlapping private deployment requests on DD's serialized
   event loop. Kill only the DD leader after preparation and use the L59
   test subreaper for its remaining process group. In a separate run kill
   the entire DD group after selection. Keep the external authority and
   guard alive until verified retirement. Deny a competing supervisor.
2. At every interruption hold four partial TLS responses, one queued
   request and another public request submitted at the pause. Check the
   precise submission sequence, all client and peer sockets, and no
   additional DNS or TLS attempts. Require supervised reap or watched
   join within two seconds. This bound depends on a running supervisor.
3. Independently reopen stopped copies of the control database and WAL
   with stock SQLite, check integrity, every historical row and both
   active IDs. Require exactly one SQL winner at the selected crash.
   Rotate the signer and allow only old releases. Require HTTP 404 for
   the changed worker and verified HTTPS for its unchanged neighbor.
4. Under renewed authorization exercise rollback while revoking the
   grant and while killing the disposable broker. Require explicit
   withholding of publication, persistent ownership through broker restart,
   no takeover before joined release, and zero launcher calls when the
   policy channel is offline. Check authorized restart with empty key
   state and signatures matching Node. Revoke a deployment at both
   boundaries and verify the exact SQL difference.

The SQL evidence covers process loss, including an uncheckpointed stop.
It does not prove device persistence, autonomous fencing of an unreachable
host or a distributed atomic commit. The watch can change immediately
after any check. Independent worker watch checks and bounded retirement
remain essential. This harness injects no writes into DD's database.
