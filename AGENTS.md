# Contributing to goose-https

Before coding, describe both the next testable deliverable and the long-term
design it advances. Prefer a small working slice of the durable architecture.
When a shortcut would duplicate work, delay the design or force rework, skip
it and record why. This is greenfield work. Break internal APIs, reorganize
modules and delete superseded scaffolding when that lowers maintenance.
Preserve the protocol, observable consumer behavior and direct Goose AOT
contracts in [SPEC.md](SPEC.md). Update specifications, tests and consumer
fixtures together.

## Plan

- **Runtime target** beat the native DD/libcurl + OpenSSL path on each
  [B17 workload](SPEC.md#b17-runtime-performance-target). Compare against
  the current shipping path and independent stock on every optimization.
  Preserve the [B19 full-file check](SPEC.md#b19-exact-ca-file-comparison)
  and B18 response selection. Compare to the current worker and stock.
  Keep the [B20 public-verifier qualification](SPEC.md#b20-public-p-256-verification)
  separate from secret operations. Prove a matched full-worker improvement
  with all validation and obtain independent review before promotion.
  Recheck the independent provider gate when native linkers
  support feature detection and bulk AES-GCM. Counter-mode AES and P-256
  verification dominate separate workloads. Never hard-code CPU support
  or skip trust checks. Long term require a reviewed, directly supported
  provider and the same result through the real DD application. Keep
  slower cells visible. Inconclusive results do not count as wins.
  Retain correctness, trust, durability, cancellation and no replay even
  if the fastest compliant implementation still loses to stock.

- **DD providers** keep [D27](DD_ABI.md) aligned with the pinned Linux
  registration inventory. Preserve D28 and D29 queue and delivery
  tests and both full-link variants. Keep the D36 shared module and
  two-epoch publication checks alongside the D37 Linux socket probe.
  Preserve D39's real DD control plane and persistent JS lifecycle.
  Keep DNS answer parsing independent of sockets. Preserve D41–43
  signed assignments, concurrent publications, retained traffic and
  authority withdrawal. Preserve D44 interruption before and after
  selection. Next exercise loss inside the existing control transaction
  and after heap publication before the client receives acknowledgement.
  Verify recovery against the signed head without replay or a second
  deployment journal. Test larger releases when the
  shared storage gate covers page splits and overflow. Do not split or
  re-encode application records in the transport to hide these limits. Keep the
  explicit pin set and physical route on the trusted side. Avoid a second
  key registry because DD already owns each key in its isolate.
  Retain D27 and D28 as negative controls. Long term
  require a complete server, independent DNS and trust evidence, and
  JS delivery through the admitted production launcher.
  Never satisfy an import with a placeholder or substitute TLS primitive.

- **Recovery** test the broker against the existing direct admission and
  DD shutdown paths. Synchronize each change before success, retain
  ownership through crashes and quarantine prior approvals on restart.
  Do not add a second grant path for recovery. Long term require an
  independent monotonic authority, trusted time and verifiable retirement
  even across failover, host suspension and power loss.

- **Fencing** give one confirmed launcher exclusive ownership per scope.
  Test direct AOT revocation, partition expiry and confirmed retirement
  across two independent supervisor directories. Keep this on the existing
  DD shutdown and worker join paths. Check watch loss in workers before
  dispatch and during I/O. Slot-by-slot cancellation alone lets a newly
  awakened worker race the sweep. Never let timeout or a lost socket
  stand in for a join. Long term require an authenticated, durable broker
  and an independent deployment fence before takeover of an unreachable host.

- **Operational admission** put the independently provisioned policy and
  time checks at the existing generation barrier. Exercise cold start,
  replay, key changes, uncertain confirmation and deliberate preselection
  with private disposable peers. Do not derive approval from local state
  or grant an authority handle to workers. Long term require an audited
  remote or hardware authority, revocation of running generations, durable
  trusted time and independent deployment review. A second local head
  or an implicit stock retry would defeat that design.

- **Now** keep the specification and independent local reference harness
  reproducible on pinned goosew direct WebAssembly and wtime-aot Linux x64.
  Track excluded coverage explicitly. Fix the primary path before expanding
  features. A stock C-backed executable may serve as a separate oracle.
  Never substitute a C backend for a failing direct build.
- **Queue** measure DD submission through receipt on the real four-worker
  pump. Preserve the exact JSON boundary and reject oversize completions
  before Base64 allocation, only after full verification and decoding.
  Prefer this over increasing queue capacity or fragmenting atomic results.
  Long term use the same owned delivery and cancellation contract for the
  guest, with independent review of scheduler and cryptographic costs.
- **Next gate** preserve D16–D17 generation ownership and B10 cost
  attribution. Split record authentication from copies, framing,
  wait time, trust reads and bounded queue delivery. Retain full source
  reads, authorization and validation even on a reused connection.
  Measure warm and fresh with the same verification policy. Do not fork
  codecs or change TLS to improve the producer workload. Long term
  gate real SQL and authenticated activation on the same contracts.
- **Controls** preserve D13 through D15 in both profiles. Compare the
  shared native and interpreted guests using identical restored routes,
  inputs and retirement accounting. Profile producer wait and receiver
  costs separately for identity, gzip and deflate before tuning buffers.
  Never extend the continuation limit or enable retained JS heaps to
  hide setup. Require per-owner snapshots, fuel, zero-fill, stale-handle
  rejection, cancellation and shutdown. Long term require independent
  host and native resolver review and the same gates for live SQL and JS.
- **Streaming** preserve D12 live coded response delivery across the D11
  barrier. Reuse the pinned Scriptw producer and the existing bounded
  decoders. Pause decoding on the same per-lane credit as identity and
  propagate cancellation in both directions. A full-body spool would
  hide pressure and duplicate the atomic JSON path. Keep that path atomic
  and reserve provisional chunks for an explicit streaming endpoint.
  Long term require the same ownership and verified completion in the
  guest fetch API, plus matched stock workloads and independent review.
- **Activation** preserve D11 activation on restored DD routes through
  the shared Linux event loop and codec workers. Inject failed synchronization,
  supervisor loss, disconnects and deadlines. Keep delivery bounded through
  the same owner and queue, without an alternate production server. Preserve
  B8 and D9. Keep the serial publisher separate from worker file grants.
  Use independent initialization and an external commitment to test disk
  rollback. A second file on the same rollback domain cannot establish
  freshness. Long term require authenticated operations, protected monotonic
  state, trusted time and integration with DD's complete JS lifecycle.
- **Performance** keep both B3 controls and the stock comparator when
  measuring further changes. Use B4 to distinguish path building from
  signature math. Evaluate any joint P-256 multiplication in the upstream
  crypto library with independent review and differential tests. Preserve
  offered groups, fresh entropy, full verification and cancellation.
  Avoid cross-connection state until the consumer can enforce its ownership,
  policy, trust rotation and lifetime. Keep instrumentation in test builds.
- **Trust milestone** preserve D7 with immutable worker-owned pools and
  B6 with matched persistent workers. Check every file before dispatch.
  Skip a TTL cache because it delays removals and duplicates supervisor
  policy. Next test enabled and distrusted anchor selection against the
  target host's actual policy before extending the supported layouts.
  Keep durable trust ownership at the host boundary and require
  [independent review](SECURITY_REVIEW.md) before any traffic switch.
- **Next** preserve D3/D4 with the shared C14–C17 readers. Match
  DD's actual offer and keep provisional output private until framing and
  decoding finish. Preselect rollback for unsupported representations.
  Keep D5 restricted to explicit snapshots. Require installed CA and
  rotation tests in D6 on both profiles. Preserve every DER entry and enforce
  issuer time at path selection. Keep the supervisor responsible
  for enabled roots, distrust and rotation. Do not filter the bundle. Keep default trust on libcurl. No decoder, trust or socket policy in the
  protocol engine. Preserve B2, bounded DD content decoding, 16-slot
  cancellation and rollback under both direct profiles. Adopt shared
  goose-linux option and thread capabilities as they become available.
  Preserve P3 and P4 on the shared goose-linux scheduler. Require
  the independent startup and queue limits, and the full DD pool. Keep the queue result limit until
  bounded ownership transfer can cover full-size results. Maintain the
  separate single-transfer 8 MiB tests. Keep system trust and other codings on the
  established path. Use unchanged shared source pins for codecs and
  Linux host support, with any temporary probes confined to tests.
- **Long term** keep framing, TLS and host I/O separate. Share the engine
  across DD and wtime WASI hosts, with host-owned resolution, permissions,
  deadlines, trust configuration and cancellation. Require measured resource
  use, concurrency and portability, independent TLS review and tested rollback
  before any production recommendation. Keep verification mandatory.

## Checkpoints

Test each coherent increment, commit and push it directly to **main** of the
private **mewhhaha/goose-https** repository promptly. Check destination and
visibility before pushing and compare GitHub's main SHA with local HEAD
afterward. Never force-push, overwrite others' commits, push to a consumer,
change consumer defaults, deploy, publish private data or commit test keys.
A documented failing reproducer may be a checkpoint when it identifies a
real blocker. Report it as blocked. If publication fails, retain the commit
or a portable patch and report the exact error.
