# Independent review packet

**Review remains open. Keep production on libcurl.** No production key, service,
deployment or upstream crypto change is included. This private packet
supports an independent review. It is not an approval.

See the [production verification matrix](VERIFICATION.md) for current limits.

## Scope and evidence

- [D21](SPEC.md#d21-independent-policy-and-time-admission) defines the
  policy and trusted-time interface. Trace [admission](integrations/dd/authority.goose)
  through [local commit](integrations/dd/generation.goose) and
  [signature and rule validation](integrations/dd/publication.goose).
  Review all [external prerequisites](SECURITY_REVIEW.md#d21-external-provisioning-checklist).
- [Restart](tests/dd/restart.py) uses separate fixture processes
  for [durable local policy](SPEC.md#d25-durable-disposable-broker-recovery)
  and volatile UTC. Require all 18 interrupted transitions per profile,
  including the six injected fsync errors and refusal of orphan takeover.
  Inspect [ordered resume](SPEC.md#d26-ordered-process-resume) separately.
  Verify the harness holds DD until after watchdog exit and reports
  whole-host suspend as untested. Look for rejected replays, lost confirmation,
  rollback of local files, revocation, cold denial and the negative
  control that restores **both** trust domains. The shared machine clock
  and process cuts cannot prove trusted time or power-loss durability.
- [D22](SPEC.md#d22-exclusive-ownership-and-bounded-retirement) checks the
  competing launchers, saturated worker queues, finite leases, stale tickets
  and release after join. [D23](SPEC.md#d23-two-restored-dd-supervisors)
  repeats the handoff in the restored public server. Require the logs to
  report join times and budgets in both profiles. Check [who must supply
  the remaining evidence](SECURITY_REVIEW.md#d22-and-d23-release-responsibilities).
- [DD lifecycle](tests/dd/lifecycle.py) runs restored routes, real workers,
  cancellation and interrupted POSTs. Check no launch or replay after
  admission failure. Check the scoped live SQL and JS gates separately
  below. Deployment fencing, autonomous loss detection and original-linker
  thread support remain open.
- [Persistent WebCrypto and HTTPS](DD_ABI.md#d39-persistent-js-worker)
  require the pinned private histories and D38 command. Inspect DD's
  publication order, active heap identity, old transfer cancellation,
  inherited file capabilities and the stock SQLite reopen. Confirm both
  listeners enforce their intended access. Verify the [assignment
  format](DD_ABI.md#d41-authenticated-worker-assignments) and
  [concurrent publication cases](DD_ABI.md#d43-concurrent-persistent-publications).
  Check that membership follows the signed worker and release, including
  across policy ID changes. Review the issuer and the resolver's exact
  pins independently before considering any wider authority. Inspect [D40](DD_ABI.md#d40-dns-answer-policy) for what the
  local DNS tests can establish.
- [Interrupted selection](tests/dd/store_cases.py) drives [D44](DD_ABI.md#d44-interrupted-sql-selection-and-runtime-publication)
  at both sides of the control store. Inspect the stopped database, the
  process group and the supervisor's watch separately. Verify that lost
  acknowledgments never cause blind retries or implicit rollback. Check
  physical durability and external fencing independently.
- [D27 and D28](DD_ABI.md) separate the unregistered baseline from
  the six source bindings. CI runs the real JS fetch subset. Require
  separate private L59 runs. Compare the five remaining EVP signatures
  in the HTTP-only control with the D32 full registration and require
  actual static ELF usage. Repeat with [D33](DD_ABI.md#d33-full-server-js-exercise)
  to exercise the full isolate and scheduler through test signals.
  Check the D31 caps, key handling and watch cancellation. Require
  independent review before deployment.
- [D30](DD_ABI.md#d30-stock-webcrypto-reference) checks only the old
  native provider. Require candidate comparisons through DD's wrapper
  and a successful full link separately. The standalone C oracle is
  neither a dependency of the direct build nor a fallback.
- [CI](https://github.com/mewhhaha/goose-https/actions/workflows/direct.yml)
  checks both direct profiles using fixed manifests. The generated
  packet's CI.json identifies the exact SHA, run, profiles and steps.
  Verify that evidence on GitHub. A private source comparison requires
  separate local repositories. No CI result demonstrates side-channel
  resistance or security of the TLS or native runtime implementation.

## Reproduction

Use the pinned Debian image and packages in [direct.yml](.github/workflows/direct.yml),
a full local checkout and the [sibling revisions](vendor/server/README.md).
Run each command with assertions enabled. The setup needs access to
the pinned build inputs. All test endpoints are disposable.

```sh
set -eu
sh scripts/toolchain.sh
export PATH="$PWD/build/tools/goose-to-wasm-v2026.6-5-linux-x64/bin:$PWD/build/tools:$PATH"
for profile in fast release; do
  python3 -B tests/dd/compare.py --profile "$profile"
  python3 -B tests/dd/restart.py --profile "$profile"
  python3 -B tests/dd/combined.py --profile "$profile" --sources ../goose-linux ../goose-codecs ../goose-sqlite
done
python3 -B tests/dd/persistent.py --profile release --compare-baseline --count 24
python3 -B tests/dd/persistent.py --profile release --costs --count 24
python3 -B tests/dd/queue_bench.py --profile release --compare-baseline --costs --count 12
```

Use [D15](SPEC.md#d15-matched-public-guest-modes) for matched native
stock and [B13/B14](SPEC.md#b13-and-b14-release-observations) for
historical timings. Record authentication and fresh signature verification
remain costly. Any upstream cryptography or code generation work requires
separate authorization and independent review.

From a verified checkout, run `python3 scripts/review.py RUN_ID OUTPUT.tar.gz`
after both jobs finish. This reads GitHub Actions metadata for this private
repository and packages committed files only. Keep the packet private.

## Independent review of JS ownership

Reproduce [D36](DD_ABI.md#d36-native-module-and-service-comparison)
on a clean machine with both toolchain profiles. Check the private
source pins and independently regenerate the Node results. Preserve
the D27 and D28 negative links. Review the following before expanding
the supported surface.

- Trace every route to op 13 and the internal owner operation. Confirm
  the JS caller cannot select a slot, realm, instance, watch or deadline.
  Check integer limits, starvation, thread loss between confirmations,
  draining on shutdown, and all alternate paths for returning a result.
- Audit the VM's WeakMap, mutable prototypes, algorithm and usage copies,
  garbage collection, exception and debug paths. Verify key bytes cannot
  escape via a service, structured clone, snapshots, logs or process
  reuse. Characterize residual raw and encoded copies. Fixture rejection
  of JSON handles does not prove confidentiality against untrusted JS.
- Independently review primitive implementations, JS verification loops,
  generated native code, randomness, IV discipline, side channels,
  key destruction and cross-tenant memory pressure. The fixture tests
  deterministic public inputs and never certifies these properties.
- Repeat publication races at persistent deploy, restore and rollback
  boundaries and under worker crashes. Authenticate the real broker,
  clock and monotonic state. Test power loss on the deployment filesystem.
  Keep the current providers selected until these and the existing TLS
  and fallback gates are independently approved.
