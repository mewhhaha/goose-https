# Independent HTTPS release review

**Open. No production approval.** CI can demonstrate selected outcomes
and accounting. It cannot establish security, distribution policy parity,
side-channel resistance or safety of a traffic switch. Keep system trust
and rollback on libcurl. A reviewer independent of implementation must
record the exact source and toolchain SHAs, environment, evidence, findings,
remediation and retest for each item below before any recommendation.

- [ ] Trace DD policy through redirects, resolution, permissions and the
  physical route. Attempt to influence host, SNI, trust, mode and rollback
  through untrusted input. Confirm no retries after any attempted exchange.
- [ ] Authenticate the supervisor and updates. Inspect owner, mount, grants,
  directory lifetime, symlinks, atomic file replacement and recovery. Check
  active enabled and distrusted anchors against each target system's actual
  libcurl configuration, including local overrides, p11-kit and revocation.
  Define the deadline for removal and cancellation of in-flight generations.
- [ ] Review D9 signature encoding, signer separation, key custody and
  rotation, deployment-specific audience, authenticated head delivery,
  restart and crash rollback protection, ACL ownership and clock integrity.
  Test revocation during active traffic and publication failure recovery.
- [ ] Audit per-lane receipts, terminal cancellation races, stale and
  recycled transfer IDs, realm lifetime, queue failure and shutdown.
  Confirm no socket can carry another tenant’s traffic.
- [ ] Review D5–D7 bounds, complete parse and rejection, duplicate subjects,
  expired and renewed anchors, clock changes, historical self-signature labels,
  CA constraints, EKU, critical extensions, name constraints, DNS identity and
  alternative paths. Differentially test ambiguous and malformed chains.
- [ ] Review the single-owner lease, route and realm binding, peer-chain
  expiry calculation, TLS close and wipe, pending data and half-close races.
  Check that idle turnover and cancellation cannot replay a POST. Require
  full path expiry and per-realm ownership before extending reuse.
- [ ] Audit the pinned verifier, TLS transcript, key exchange, signatures,
  entropy, record limits, alerts, shutdown, secret lifetime and generated
  native code. Evaluate timing and memory safety independently.
- [ ] Exercise concurrent rotation, hostile input sizes, read errors,
  cancellation, slow files, memory pressure and worker shutdown. Measure
  peak resident memory and tail latency with representative production
  chains, traffic and update frequency. Check all descriptor lifetimes.
- [ ] Review framing, decompression limits and externally visible partial
  output on failure. Rehearse pre-dispatch rollback and observe denied,
  cancelled and rejected requests without logging secrets or user data.

Use [SPEC.md](SPEC.md) for reproducible checks and scope. Track unresolved
risks explicitly with an owner and disposition. Passing a fixture does not
close any item here.

## D10 deployment evidence still required

- [ ] Identify the authority for head, signer and reliable time. Verify
  independent persistence, key retirement, recovery after split commits
  and replay of a restored disk with a live remote authority.
- [ ] Validate exclusive launch, descriptor inheritance, supervisor death,
  filesystem durability and fault handling on the deployment volume.
  Repeat power-loss and failed sync tests. Process termination alone is
  insufficient evidence.
- [ ] Integrate the outbound transfer barrier with restored routing, the
  real JS delivery queue and SQL lifecycle. Measure revocation latency
  during active load, loss of time service and controlled shutdown. Audit
  the stock selection point and demonstrate no automatic replay.

## D12 review boundary

- [ ] Confirm the eventual guest API keeps atomic JSON separate from
  provisional response streams. Require all consumers to discard failed
  streams, including after valid prefixes, checksum errors or resets.
- [ ] Review the compressed-input cursor, cumulative limits, record and
  decoder allocation sizes, queue credits, blocked upload cancellation
  and terminal ownership under concurrent policy revocation. Verify no
  stale completion or retry with the actual deployed supervisor.
- [ ] Before optimizing Scriptw initialization, independently validate
  isolation after memory growth, failed reset, timer suspension, cancelled
  codec jobs and worker retirement. Include cross-realm leakage tests.
