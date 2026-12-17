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

- **Now** keep the specification and independent local reference harness
  reproducible on pinned goosew direct WebAssembly and wtime-aot Linux x64.
  Track excluded coverage explicitly. Fix the primary path before expanding
  features. A stock C-backed executable may serve as a separate oracle.
  Never substitute a C backend for a failing direct build.
- **Next gate** implement B8 certificate deadlines and D9 authenticated
  publication with realm-bound DD workers. Keep a single owner per socket.
  Extend the existing direct queue instead of building a separate pool.
  Long term require independently provisioned keys and durable publication
  state. Keep live deployment blocked when those prerequisites are absent.
- **Current deliverable** require D8 differential evidence on managed Debian
  generations and B7 matched persistence. Keep the long-term supervisor
  responsible for authenticated policy, request isolation and revocation.
  Skip bundle-only system discovery and shared pooling because neither
  preserves those contracts on the current host.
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
