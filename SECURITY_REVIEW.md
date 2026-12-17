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

## D21 external provisioning checklist

Do not install fixture processes, keys, records or host grants. Before
deployment require independently reviewed evidence for every item.

- [ ] Establish a deployment identifier, authorized publisher, initial
  signer and exact public artifact digest, initial epoch and trusted
  time floor out of band. Bootstrap the dedicated local directory once
  from that record. Keep signing material and recovery credentials
  outside the worker, its image, its filesystem grants and the writer.
- [ ] Provision a monotonic authority on hardware or a service outside
  the disk rollback domain. Verify serialization, durable compare and
  swap, approval revocation, same-epoch immutability, nondecreasing time,
  old-key retirement, split-commit resolution, host fencing and disaster
  recovery. Confirm that local proposals cannot authorize a signer.
- [ ] Independently provision a reliable UTC service with bounded error,
  non-regression across restarts and an authenticated loss-of-time signal.
  Define handling of suspend, time jumps, isolation, process stalls and
  delayed replies. Require fail-closed lease expiry and measured drain
  latency. The fixture's host wall clock cannot demonstrate these properties.
- [ ] Audit the broker that grants private nonblocking descriptors for
  each role. Authenticate endpoint identity and deployment scope, protect
  confidentiality and integrity, enforce caller permissions, exclude
  descriptor leaks and test replacement, replay and cross-tenant access.
  Review the OS random source and the wire contract independently.
- [ ] Exercise control-plane loss during POST and streaming under load
  on the target filesystem and actual DD deployment. Verify worker joins,
  power interruption, independent recovery, operator-only stock selection
  and absence of replay. Record residual risk and explicit approval.

## D22 and D23 release responsibilities

The disposable broker serializes one scope on a locked local directory. Both
launchers use private test controls. They share a kernel, clock and test
administrator. The administrator's D command models trusted proof of
join. The D22 ownership number alone is neither an authenticator nor a
fence that an arbitrary HTTPS origin can enforce.

### Decisions and evidence needed from deployment owners

- **Identity and access.** Select the provisioning authority and decide
  which identities may approve, claim, revoke, attest shutdown or recover.
  Require mutual authentication, channel integrity and confidentiality,
  deployment and role binding, and replay-resistant sessions. Bind each
  ticket, watch and join proof to a workload identity, launch instance,
  exact policy and fence number. Isolate writer, watchdog, worker and
  administrative grants. Test credential revocation and prevent stale
  hosts or another launcher from releasing a live grant.
- **Durability.** Choose an independent linearizable store or hardware
  service with rollback-resistant state. Persist the current head and
  time floor, highest approval including withdrawals, consumed tickets,
  next non-recycled fence, active owner and release state before success.
  Test leader changes, split commits, backup restore, key retirement,
  power interruption and lost replies. Require independent reconciliation
  of unknown outcomes. Neither a failed watch nor a timeout authorizes
  takeover.
- **Availability.** Set the allowed outage, maximum stale time, lease
  duration and stop budget for the deployment. Size capacity for full
  drain and fresh admission. D22 has no renewal. On loss of approval
  or trusted time, signal every current owner and cease grants. Require
  local deadlines across suspend or a fail-closed resume barrier. Test
  host pauses, partitions, overload, delayed signals and clock failure.
  To resume when authenticated join proof is impossible, independently
  fence the old host from egress and verify this before releasing its
  owner record. Otherwise remain unavailable. Rehearse an operator's
  separate pre-dispatch stock choice without replay.

### Independent reviewers and local follow-up

- Commission independent review of the TLS and certificate implementation,
  native compiler/runtime isolation, broker protocol and deployment fencing.
  Obtain an explicit switch decision only after review and fallback tests.
  No production credential or infrastructure is needed for the local suite.
- D25 covers broker process cuts and injected sync failures. Independently
  test storage failover and a whole-host pause. D24 stops only the controller.
  [D26](SPEC.md#d26-ordered-process-resume) stops all six local processes
  with an externally ordered resume on an awake kernel. Require independent
  egress quarantine before any real thaw. Repeat on live SQL and the full JS
  delivery queue when their direct integrations are available. Preserve
  strict clock checks, the existing negative certificate cases and resource
  limits. Original-linker thread support and representative throughput
  remain separate gates. Upstream cryptography or native code generation
  work needs separate authorization and review.

## D31–D33 independent WebCrypto review

Keep the staged adapter off production traffic. Require evidence beyond
the [bounded provider cases](DD_ABI.md#d31-bounded-webcrypto-provider).

- [ ] Review hash ID selection, lengths and integer conversions at every
  JS, serialization and Goose boundary. Compare approved algorithms, key
  usages, extractability, import errors and key derivation policy with the
  deployed DD contract. Review limits on message size and key use for
  short GCM tags. Treat work ceilings as compatibility restrictions.
  Never lower a requested work factor.
- [ ] Review Bigmongoose at the pinned SHA, the staged GCM verifier, compiler output and the
  actual runtime for timing and memory side channels. Check GCM tag
  authentication before plaintext release, IV uniqueness requirements,
  rejected-output handling and misuse of legacy algorithms. Test on
  deployment hardware. No constant-time claim follows from known answers.
- [ ] Trace key bytes through JS WeakMap state, VM strings, base64, scratch
  storage, allocator reuse, fork boundaries, logs and crash dumps. Check
  whether erasure survives optimization and whether retired heaps or
  recycled realms can observe preceding keys. Use disposable material.
- [ ] Measure memory and CPU across many adversarial turns and concurrent
  isolates. Establish cancellation latency for the maximum accepted call,
  withdrawal during computation and generation drain under load. The
  one-shot primitives do not accept an interrupt. Require a separately
  reviewed mechanism before promising preemption.
- [ ] Exclude fixture op 90, review entry, test roots and local resolver
  from deployment. Verify authenticated startup, fail-closed operation,
  independent trust and rollback controls in the actual service.

## Persistent assignment review

- [ ] Independently check D41 signed bytes, domain separation, integer
  bounds, duplicate names and policy IDs, DD name normalization, exact
  source and configuration bytes and the scope of all excluded inputs.
  Audit signer issuance, authorization, rotation and recovery separately
  from access to the private deployment API.
- [ ] Check assignments at restore, rollback, initialization, key creation,
  each crypto operation and HTTP transfer, including cancellation during
  publication and shutdown. Confirm stale jobs cannot reach recycled heaps.
  Inspect inherited memory, descriptor ownership and isolation under
  untrusted JS. Remove the fixture queue observer before deployment.
- [ ] Establish behavior when the broker changes during a storage commit.
  Require independent fencing and time, a power-loss and recovery campaign
  on the intended filesystem, safe size limits, and consistency between
  durable deployment selection and authority after recovery. D43 checks ordinary restart.
  D44 adds process interruption, changed grants and broker loss. Neither
  proves persistence after a device power cut or atomicity between stores.
