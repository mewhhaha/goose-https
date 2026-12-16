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
- **Next** exercise DD's policy and worker with goose-linux on loopback.
  Test pre-dispatch rollback to DD/libcurl and compare cold and persistent
  workers on one fixture. See SPEC L1–B1. Keep system trust and decoded
  requests on the existing path until their own gates pass. Use goose-codecs
  for bounded gzip when ready. Local syscall and codec copies with diverging
  implementations would duplicate work and make future upgrades harder.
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
