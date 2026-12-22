# Local HTTPS measurements

## B48 historical quiet-host three-arm qualification (`wtime-aot v0.18.33`, pre-QA remediation `566ad64`)

Retained as the historical quiet-host qualification for `goosew v2026.6-13 /
wtime-aot v0.18.33` at `566ad64` prior to the verify-before-decrypt AES-GCM
refactor (`QA-F01`) and secret-erasure hardening (`QA-F02`). A fresh quiet-host
`B49` three-arm capture is required to re-qualify the post-remediation worker
binaries.

[The `goosew v2026.6-13 / wtime-aot v0.18.33` three-arm trial](docs/benchmarks/b48/README.md)
(comparing the candidate with synchronized `goose-linux 0fdc181f` and
`goose-codecs 5f10c7a` against immutable control `339768f` — built with its
own verified `wtime-aot v0.18.21` toolchain — plus Debian `libcurl 8.14.1 /
OpenSSL 3.5.10`) passed `tests/dd/b17.py --gate` in **all four workloads (4/4)**
across **three consecutive quiet-host CPU-0 trials (`3/3`, `12/12` cells, `71/72`
paired wins vs stock)** while preserving full B19 CA file + EOF verification on
every dispatch: in the archived capture (`r2`, `24/24` wins vs stock), release
wall p50/p95 ratios vs stock were **0.700×/0.701×** (`3 B fresh`, 6/6,
`0.8625 / 0.8855 ms`), **0.929×/0.938×** (`3 B reused`, 6/6,
`0.1110 / 0.1200 ms`), **0.693×/0.688×** (`64 KiB fresh`, 6/6,
`0.9495 / 0.9705 ms`), and **0.808×/0.809×** (`64 KiB reused`, 6/6,
`0.1975 / 0.2080 ms`), beating `339768f` in every release cell
(`0.963×–0.988×` p50, `0.959×–0.984×` p95), cutting median peak release worker
RSS to `5.01–5.20 MiB` (`5,134–5,328 KiB`, vs `14.31–14.45 MiB` stock; `250 KiB`
below `B47`), and cutting `fast` (`-O0 --baseline`) warm latency to
`0.448×–0.871×` p50 / `0.452×–0.869×` p95 of `339768f` (`12.9%–55.2%` p50 /
`13.1%–54.8%` p95 faster; per-cell median cold first-request `99.2–101.1 ms` →
`14.9–15.3 ms`). In a separate matched quiet-host `--compare-b47` run against
the `v0.18.21` shipping worker `6c5ffab`, release beat stock `6/6` in all four
cells (`0.692×–0.933×` p50, `0.693×–0.910×` p95), passed **3/4** strict
`b17.py --gate` cells and **4/4** `< 1.05×` adoption-guard cells (improving or
matching 7 of 8 percentiles at `0.993×–1.000×` p50 and `0.977×–0.996×` p95,
with `3 B fresh` p95 `0.9125 vs 0.9085 ms` / `1.004×`), cut release RSS by
`512–516 KiB`, and improved `fast` by `11.9%–50.8%`. Earlier non-quiet trials
under background `clang-23` load (`0.25 → 4.06`) are disclosed in
[docs/benchmarks/b48/README.md](docs/benchmarks/b48/README.md). Under
`tests/dd/combined.py --vendored` in Debian Trixie CI (`50962842490`) on
`wtime-aot v0.18.33`, all 4/4 `fast` and 4/4 `release` staged isolation and
lifecycle suites pass on the unchanged 3,000 ms B28 lease, and the full
`direct.yml` matrix passes in both profiles. Independent review in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains open before changing
production defaults.

## B47 historical quiet-host three-arm qualification (`wtime-aot v0.18.25`)

Retained as the historical quiet-host qualification for `goosew v2026.6-13 /
wtime-aot v0.18.25`.

[The `goosew v2026.6-13 / wtime-aot v0.18.25` three-arm trial](docs/benchmarks/b47/README.md)
(comparing the candidate with synchronized `goose-linux 9ff3f03` and
`goose-codecs 506a218` against immutable control `339768f` — built with its
own verified `wtime-aot v0.18.21` toolchain — plus Debian `libcurl 8.14.1 /
OpenSSL 3.5.10`) passed `tests/dd/b17.py --gate` in **all four workloads (4/4)**
on bare-metal CPU 0 while preserving full B19 CA file + EOF verification on
every dispatch: release wall p50/p95 ratios vs stock were **0.697×/0.692×**
(`3 B fresh`, 6/6, `0.8560 / 0.8695 ms`), **0.925×/0.933×** (`3 B reused`, 6/6,
`0.1110 / 0.1180 ms`), **0.690×/0.694×** (`64 KiB fresh`, 6/6,
`0.9445 / 0.9635 ms`), and **0.816×/0.814×** (`64 KiB reused`, 6/6,
`0.1950 / 0.2035 ms`), beating `339768f` in every release cell
(`0.961×–0.991×` p50, `0.963×–0.995×` p95), cutting peak release worker RSS to
`5.26–5.45 MiB` (`5,384–5,578 KiB`, vs `14.36–14.65 MiB` stock), and cutting
`fast` (`-O0 --baseline`) warm latency to `0.448×–0.876×` p50 / `0.450×–0.883×`
p95 of `339768f` (`12.4%–55.2%` p50 / `11.7%–55.2%` p50/p95 faster; `6/6` wins
vs stock in all four fast cells; per-cell median cold first-request
`98.4–98.7 ms` → `16.0–16.2 ms`). In a separate matched `--compare-b47` run
against the `v0.18.21` shipping worker `6c5ffab`, release beat stock `6/6` in
all four cells (`0.691×–0.929×` p50, `0.691×–0.930×` p95), passed **3/4**
strict `b17.py --gate` cells and **4/4** `< 1.05×` adoption-guard cells
(improving 7 of 8 percentiles at `0.996×–0.998×` p50 and `0.964×–0.998×` p95,
with `64 KiB reused` p50 `0.1960 vs 0.1955 ms` / `1.003×`), cut release RSS by
`260–262 KiB`, and improved `fast` by `11.9%–50.8%`. Under
`tests/dd/combined.py --vendored` on `wtime-aot v0.18.25`, all 4/4 `fast` and
4/4 `release` staged isolation and lifecycle suites pass on the unchanged
3,000 ms B28 lease, and the full `direct.yml` matrix passes in both profiles.
Independent review in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains open
before changing production defaults.

## B46 historical three-arm qualification (`wtime-aot v0.18.21`)

[The `goosew v2026.6-13 / wtime-aot v0.18.21` three-arm trial](docs/benchmarks/b46/README.md)
(comparing the candidate with synchronized `goose-linux ede4021` and
`goose-codecs 506a218` against immutable control `339768f` — pinned at
`goose-linux f0ad594` and `goose-codecs 54c7e45` — plus Debian `libcurl 8.14.1 /
OpenSSL 3.5.10`) passed `tests/dd/b17.py --gate` in **all four workloads (4/4)**
on bare-metal CPU 0 while preserving full B19 CA file + EOF verification on
every dispatch: release wall p50/p95 ratios vs stock were **0.700×/0.695×**
(`3 B fresh`, 6/6, `0.8975 / 0.9380 ms`), **0.925×/0.948×** (`3 B reused`, 6/6,
`0.1165 / 0.1275 ms`), **0.695×/0.711×** (`64 KiB fresh`, 6/6,
`0.9850 / 1.0765 ms`), and **0.818×/0.797×** (`64 KiB reused`, 6/6,
`0.2045 / 0.2185 ms`), beating `339768f` in every release cell
(`0.963×–0.988×` p50, `0.962×–0.995×` p95), clearing the fast regression guard
(`0.912×–0.986×` p50, `0.919×–1.007×` p95), and cutting peak worker RSS to
`5.51–5.70 MiB` (`5,644–5,840 KiB`, vs `14.48–14.52 MiB` / `14,828–14,872 KiB`
stock, using `1 MiB = 1,024 KiB`). Three follow-up repeatability trials on
identical binaries (`Q1–Q3`, host load `2.36–3.88`) beat stock in all 16/16
cells (**94/96** paired wins vs stock across Archived + Q1–Q3, `>= 5/6` in
every cell; fast guard clear in all 16/16 cells at `0.892×–1.019×`), with
`Archived`, `Q2`, and `Q3` passing `b17.py --gate` **4/4** (**15/16**
matched-control cells) and `Q1` clearing all four stock thresholds while
`64 KiB reused` release/control p95 measured `1.014×` (`+3.0 µs`, p50
`0.988×`). Under `tests/dd/combined.py --vendored`, all four isolation suites
and three of four lifecycles pass while `fast interpreted lifecycle` remains
blocked on the B28 3,000 ms partition lease (`launch_profile.py`: `4470.6 ms`
ready vs `834.7 ms` in release, 96.6% inside DD's frozen Scriptw/wtime Wasm
interpreter under upstream `wtime-aot v0.18.21 --baseline`). Upgrading the
pinned toolchain to `wtime-aot v0.18.23` (`7c2d4369`, single-pass virtual-stack
`--baseline`, synced with `goose-linux 244fa6b`) resolves that lease blocker:
`tests/dd/combined.py --vendored` passes all 4/4 staged isolation and lifecycle
checks in both `fast` (`fast interpreted` partition `ready_ms 956.21`,
`first_reply_ms 1268.01` vs `lease_ms 3000`) and `release` (`ready_ms 915.57`,
`first_reply_ms 1206.63`), with the full `direct.yml` matrix passing in both
profiles (the archived B46 three-arm trial above remains on `v0.18.21`).
Independent review in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains open
before changing production defaults.

## B45 historical three-arm qualification (`wtime-aot v0.18.4`)

[The historical three-arm trial](docs/benchmarks/b45/README.md)
(`goosew v2026.6-11 / wtime-aot v0.18.4` against immutable control `e5e40fe`
and Debian `libcurl 8.14.1 / OpenSSL 3.5.10`) passed `tests/dd/b17.py --gate`
in **all four workloads (4/4)** on bare-metal CPU 0 while preserving full B19
CA file + EOF verification on every dispatch: release wall p50/p95 ratios vs
stock were **0.739×/0.728×** (`3 B fresh`, 6/6), **0.921×/0.944×** (`3 B reused`,
6/6), **0.729×/0.721×** (`64 KiB fresh`, 6/6), and **0.814×/0.818×** (`64 KiB reused`,
6/6), beating the `e5e40fe` control in every release cell (`0.920×–0.950×` p50,
`0.878×–0.985×` p95; `0.878×–0.985×` combined) and clearing the fast regression
guard (`0.912×–0.954×` p50, `0.856×–0.989×` p95; `0.856×–0.989×` combined).
Three follow-up trials on identical binaries under heavy host contention
(`R11–R13`) repeatedly passed `3 B fresh`, `64 KiB fresh`, and `64 KiB reused`
(`3/4` overall, beating `e5e40fe` in every release cell and clearing the fast
`< 1.05×` guard with `R12` fast `64 KiB reused` p95 `1.013×`) while `3 B reused`
missed the strict `<= 0.950×` stock threshold on one percentile in each run
(`0.932×/0.977×`, `0.937×/0.961×`, `0.964×/0.880×`; 5/6 paired wins each).
Three subsequent consecutive quiet-host CPU 0 trials on the same binaries
(`Q1–Q3`) passed all four release workloads (`4/4` in 3/3 trials; `3 B reused`
`0.935×/0.935×`, `0.930×/0.919×`, `0.926×/0.915×`; 72/72 paired wins vs both
stock and control, fast regression guard clear), establishing quiet-host
repeatability while retaining the contention caveat. Independent review in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) remains open before changing
production defaults.

## B43 combined worker on two CPUs

[The combined trial](docs/benchmarks/b43/README.md) improved fresh
release p50 by 41–53% and reused 3 B release p50 by 20–21% against
current Goose. On the second CPU, release 64 KiB reuse p95 rose 15.48%
and fast 3 B reuse p95 rose 16.87%. Stock won all four cases twice.
The default worker remains unchanged.

## B42 trusted CA comparison

[Fixed groups of eight words](docs/benchmarks/b42/README.md) reduced
isolated comparison time by 32% in release and 34% in fast. On
3 B reused requests median CPU time fell in both builds, while
release median latency rose 11.78%. Both profiles failed the
whole-worker guard. Keep the byte and boundary tests.

## B41 guest compiler settings

[Disabling outlining](docs/benchmarks/b41/README.md) lowered the 3 B
reuse release median by 36.85% but raised fresh 3 B p95 by 13.07%
and fresh 64 KiB p50 by 6.09%. Both profiles lost all four workloads
to stock. The bundled-host switch produced identical binaries.

## B40 full-worker profile-guided optimization

[Training the complete worker](docs/benchmarks/b40/README.md)
raised release fresh p95 by 6.4% on 3 B and 5.4% on 64 KiB.
Every fast workload was slower. No profile is distributed or selected.

## B39 TLS setup and cleanup

[Additional clocks](docs/benchmarks/b39/README.md) separate key setup,
Finished and cleanup from signature checks and record protection.
Fresh 3 B release setup and cleanup took 13.91 ms, above the 5.91 ms
stock request in that trace. All ten previous build hashes still match.

## B38 public verification on goose-crypto 0.9.7

[Public verification on 0.9.7](docs/benchmarks/b38/README.md)
cut release fresh medians by 50.6% for 3 B and 42.2% for 64 KiB.
Stock still won all four workloads. Small reused fast p95 increased
21.5%. The candidate remains experimental.

## B37 trust file checks

[Moving descriptor checks into the runner](docs/benchmarks/b37/README.md)
cut the second stat call to 0.5 µs. The whole worker missed both
profile guards. All four cells remain slower than stock.

## B36 successor provider

[goose-crypto 0.9.9](docs/benchmarks/b36/README.md) adds a compiler
barrier requirement to public verification. All 15 distinct imports
for verification and AES-GCM failed individual links on the tested
direct targets. Only the selected provider ran the vectors.

## B35 worker time breakdown

[Tracing the dispatch boundary](docs/benchmarks/b35/README.md) put the
two fresh 3 B signature checks at 36.1 ms in release and 64 KiB reused
record opening at 11.2 ms. With small reused replies, file validation
took 155 µs including 91 µs in the full-file comparison.

## B34 accelerated record dependency

[All ten provider imports](docs/benchmarks/b34/README.md) failed
independent direct links in both host modes and profiles. The shipped
record checks passed. An accelerated result remains unavailable.

## B33 receive setup and host variation

[Copying an immutable zero buffer](docs/benchmarks/b33/README.md)
reduced setup from 45 to 3 µs on reused 3 B release requests.
Stock retained the median lead in all four cells. Two byte-identical
builds also differed by up to 20% at p95 on this shared host. The
adoption criteria and default worker are unchanged.

## B32 cold launch with outlining

[Outlining on the staged server](docs/benchmarks/b28/README.md#b32-outlined-server-build)
reduced executable size. None of 24 cold interpreted launches, including
the controls, returned a first reply in three seconds.

## B31 portable verifier and paired score

[The 0.9.4 trial](docs/benchmarks/b31/README.md) improved fresh release
medians by 27–28% against Goose without the newer CPU module. It missed
the fast reuse guard. Stock won all four cells. Run
`python3 -B tests/dd/b17.py --gate docs/benchmarks/b31` to check the
two complete profiles. The command exits 1 on this measured miss.

## B30 supported direct optimization

[Profile-guided and size optimization](docs/benchmarks/b30/README.md)
both changed the executable. Neither consistently reduced latency for
the same authenticated record and public signature checks. Keep the
current direct compiler settings.

## B29 where the request time goes

[Same-request traces](docs/benchmarks/b29/README.md) show that the
two signature checks and record work together took longer than the
entire stock median in three of four cells across every traced round.
Reused 3 B responses improved 22% against Goose in the release trial.
Stock won all four cells and fresh 3 B p95 regressed in both profiles.
The selected worker is unchanged.

## B28 staged DD launch

[Cold launch traces](docs/benchmarks/b28/README.md) separate compilation,
initialization and handler time from the warm worker comparison. Both
interpreted profiles lost the partition lease before the first reply.
Both native lifecycles passed in the same suite. A separate native fast
expiry run missed readiness. The combined check remains blocked.

## B27 direct provider import audit

Both direct host modes emitted the same [ten provider imports](docs/benchmarks/b27/README.md)
for 0.9.5 AES-GCM. The standalone and DD builds rejected CPU detection
and the separate bulk operation. Each mode passed six shipped 0.9.1
vector checks. No alternative accelerator ran.

## B26 hybrid offer cost

[Preparing the same hybrid offer](docs/benchmarks/b26/README.md)
was faster in isolation. Combined with B20, fresh release p50 improved
by 52% for 3 B and 43% for 64 KiB against Goose. Reused 64 KiB p95
rose 5.84%. The stock worker won every cell. The benchmark kept X25519
negotiation. Separate verified POSTs also negotiated X25519MLKEM768.

## B25 response reset

A [same-owner reset trial](docs/benchmarks/b25/README.md) reduced reused
3 B release p50 by 24.5% and p95 by 33.4% compared with the current
worker. Release 64 KiB p95 rose 24.0% fresh and 5.3% reused. Stock won
all four cases. Keep the existing implementation and the new isolation test.

## B24 isolated provider costs

Across [two release runs](docs/benchmarks/b24/README.md), opening a
16 KiB record with AES-256-GCM took 2.60–2.84 ms at p50 on Goose and
3.71–3.79 µs through Debian's OpenSSL binding. One public P-256 check
took 19.57–22.00 ms on the current provider and 7.59–7.99 ms on the
test verifier versus 108–111 µs on OpenSSL. These different call
boundaries help identify costs. Only the matched DD worker can score
a workload. The provider's software-only switch also failed to link.

## B22 and B23 compiler and setup trials

The [supplemental compiler pair](docs/benchmarks/b22/README.md) failed
the regression guard with each public verifier. On the primary pair,
[combining B20 and B21](docs/benchmarks/b23/README.md) cut release fresh
p50 by 41–51% and reused 3 B by 20–23% against the paired worker.
Reused 64 KiB results were mixed. Both fast runs failed the guard.
Stock remained faster in every workload.

## B21 socket and CA setup

A [second setup trial](docs/benchmarks/b21/README.md) lowered the 3 B
reuse median by 22–27% in release. Both CPUs saw substantial scheduling
interference. Other latency statistics exceeded the regression limit.
The trial is archived and the selected worker is unchanged.

## B20 public signature verification

The [opt-in P-256 trial](docs/benchmarks/b20/README.md) cut both fresh
release p50s and p95s in all six paired rounds. The stock worker remained
faster on every workload. The fast 3 B reuse p95 rose from 1.390 to
1.959 ms. That failed the guard, so this path remains test-only.
The [provider qualification](SPEC.md#b20-public-p-256-verification) runs
the original and newer public verifiers on the same independent vectors.
Private operations, record protection and the original worker are unchanged.

## B19 exact CA file comparison

**Stock DD still leads all four workloads.** The new trusted worker
compares the open CA file against the exact prior bytes using one call
and fixed local storage. This avoids a new PEM copy on every hit.
Every request still opens the file and checks all bytes, EOF and time.
The [full results](docs/benchmarks/b19/README.md) compare against
63274a2 and stock using the same peer, trust inputs, TCP settings and
handshake counts.

* **3 B reused** fell from 1.365 to 0.378 ms at release p50 and from
  2.306 to 0.724 ms at p95. Worker CPU p50 fell from 1.268 to 0.299 ms.
  Peak RSS went from 7,900 to 7,836 KiB. Stock p50 was 0.157 ms.
* **64 KiB reused** fell from 8.706 to 7.496 ms and from 12.327 to
  10.312 ms at p95. Stock p50 was 0.503 ms.
* **Fresh** had a 4.21% p95 increase at 3 B in release. Fast p50 rose
  2.43% at 3 B and 1.60% at 64 KiB. Both profiles passed the regression
  guard. Evidence for a fresh improvement is inconclusive.

Separate [release traces](docs/benchmarks/b19/release-trace.txt) show
the complete 3 B reuse trust check dropping from 1,231 to 162 µs.
The 87 µs host comparison includes file I/O. The candidate's zero
trust_io and trust_fill counters mean it skipped the separate guest
read and PEM append on hits. Compare trust_read across workers because
the scope of trust_match changed. The previous worker timed byte
comparison after reading. Do not add overlapping medians or subtract
instrumented times from wall results.

The fresh 64 KiB traces spent 14.33 ms on the issuer signature and
15.02 ms on CertificateVerify. Reused 64 KiB spent 7.68 ms opening
records including 6.91 ms in AES counter mode. Each of those three
operations alone exceeded stock's entire respective median on these
separate runs. Framing took roughly 5 µs on reused 64 KiB. The next
dependency is reviewed direct native support for both signature and
record operations. The [provider results](docs/benchmarks/b18-provider.txt)
show the unresolved CPU detection and bulk imports. A C shim, fabricated
CPU flags, a weaker cipher or skipping a signature would violate the
comparison. Keep stock as the production default.

## B18 decoder setup and record costs

**The DD worker improved, but stock still won all four release and fast
workloads.** The [new build](docs/benchmarks/b18/README.md#lean-release)
starts a decoder only after final headers select a coding. Identity uses no
decompression window. The DD worker build also uses goosew's
`--wasm-outline` to share generated region and growth helpers. It preserves
direct Wasm64, guard pages, the pinned AOT compiler and the two profiles.

The clearest gain was on 3 B responses over a reused connection. Release
p50 improved in all six rounds, from 1.5695 to 1.4265 ms at the median
of rounds. Worker CPU p50 fell from 1.4751 to 1.3401 ms and median peak RSS
from 8,092 to 7,896 KiB. The release executable shrank from 5,730,828 to
5,046,876 bytes. Stock still took 0.1750 ms. Reused p95 increased 3.31%
on 3 B and 2.13% on 64 KiB. Both fresh medians moved less than 2%.
Fast 64 KiB p50 rose 2.85% fresh and 1.42% reused. These results clear
the [regression guard](SPEC.md#b17-runtime-performance-target) but
do not establish a general latency win. Keep libcurl as the default.

### Where time goes

Separate release traces of the new worker show three different bottlenecks.

* **Fresh 64 KiB** spent 12.95 ms verifying the chain signature and
  12.56 ms verifying CertificateVerify. Both P-256 operations are mandatory.
* **Reused 64 KiB** spent 6.62 ms opening TLS records. The provider's
  counter-mode AES call took 5.81 ms and tag calculation took 0.69 ms.
  HTTP framing took 0.005 ms. Even the AES step alone exceeded the whole
  stock request in the separate wall-time run.
* **Reused 3 B** spent 1.61 ms in the full trust-source check during
  profiling. That figure comes from a different run and can exceed
  uninstrumented latency. Response setup dropped from about 172 to
  1.3 µs. A trial comparing each CA page during the read did not clear
  the tail-latency guard. The retained build performs the original
  full read, exact comparison and time checks on every dispatch.

The [provider check](SPEC.md#b18-compatibility-and-performance-checks)
found no working accelerated path on the pinned linkers or the newer
standalone release. Prioritize reviewed native AES-GCM support and
separately reviewed P-256 acceleration. For short requests the next
host improvement would be a faster bounded read into checked memory
with the same granted descriptor, length, EOF and error semantics.
No TTL, metadata-only trust cache, C fallback or upstream change was used.

See the [trial matrix, raw measurements and commands](docs/benchmarks/b18/README.md)
for first requests, p50, p95, CPU, peak RSS, negative results and limitations.

## B17 routed worker

**B17 kept the a143788 worker and libcurl default.** Stock
had lower p50 in every round for both body sizes, both connection
policies and both build profiles. Neither experimental worker cleared the
[release target](SPEC.md#b17-runtime-performance-target). The
[full tables and raw logs](docs/benchmarks/b17/README.md) separate first
command, warm p50/p95, process CPU, peak RSS and instrumented stage costs.

### What the timings say

The first trial compared the retained worker to deferred decoder setup
and stock. With release AOT and 64 KiB, the current worker's fresh median
was 37.750 ms versus 3.010 ms for stock. Reuse reduced those medians to
7.690 and 0.516 ms. In separate current-worker traces, the chain signature
and CertificateVerify took 11.084 and 10.586 ms on fresh connections.
On reused connections AES-GCM opening took 5.950 ms within 6.017 ms of
record and body processing. HTTP framing took 0.006 ms. Optimizing
framing alone cannot close that gap. On reused 3 B responses the trust
file check took 1.054 ms while record opening took just 0.013 ms.
These worker timings exclude DNS, JS and scheduling in DD's event loop.

* **Deferred decoder setup** allocated the DEFLATE window only if the
  headers selected it. On reused 3 B responses setup fell from 98.763
  to 0.283 µs, peak worker memory fell from 8,092 to 8,024 KiB and wall
  p50 fell 4.91%. Fresh 3 B p95 increased 9.25% (35.358 to 38.628 ms),
  failing the 5% guard. No claim of causality from a noisy tail.
* **Single-buffer CA read** added a pre-sized buffer and an explicit
  EOF probe to the first experiment. The required zero fill took 631 µs
  on reused 3 B responses versus 34 µs for the current page appends.
  Wall p50 rose 31.46% for reused 3 B and 8.13% for reused 64 KiB
  against the concurrent control. Both experiments retained the full
  trust check. These identity-response trials did not qualify the patches
  for compressed traffic or deployment.

The [actual provider test](SPEC.md#b17-direct-provider-gate) verified
the shipped AES-GCM implementation against an independent full-record
vector and rejected ciphertext and tag corruption. Newer bigmongoose
0.9.5 fails x64 linking on feature detection (`env.gslc_cpu_crypto`)
and an isolated bulk call (`env.gslc_gcm_blocks`) on all three tested
tool paths. See the [linker errors](docs/benchmarks/b17-provider.txt).
The next provider checkpoint requires reviewed native lowering with
real CPU dispatch and a no-C bulk implementation, followed by the
same vectors, negative cases, TLS conformance and all four cells.
Fresh TLS also needs separately reviewed P-256 acceleration. For tiny
reused responses the next integration opportunity is an authenticated
trust generation supplied by the host with equivalent invalidation,
rotation and revocation guarantees. A stale or metadata-only cache
would change the security contract.

### Reproduce B17

Use a full disposable checkout of 065c0ef with [direct tools](README.md#run-the-tests)
and the [DD reference dependencies](README.md#independent-dd-reference).
Host was a Linux 6.18.64 x86-64 Intel Xeon Platinum 8370C VM with four
CPUs of quota. Pin the entire benchmark including the loopback peer to
CPU 0. The original setup used GCC 14.2, Debian libcurl4t64
8.14.1-2+deb13u7 and libssl3t64 3.5.7-1~deb13u3. The benchmark pins DD,
the CA package and the control executable. Verify host packages separately.
All three arms shared one freshly generated chain and local trust input
per invocation. Compare within each trial. Host noise, ephemeral keys
and independent processes limit comparisons across trials.

With a clean tree the two Goose arms should have identical hashes.
To reproduce the rejected trials from the repo root, apply the patches
in sequence **only in the disposable checkout**. Each experiment gets
its own concurrent a143788 control from Git. The first command in each
profile measures latency. The second instruments the providers separately.

```sh
set -eu
for trial in decode read; do
  git apply "docs/benchmarks/b17-$trial.diff"
  for profile in release fast; do
    file="build/b17-$trial-$profile"
    taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 24 --rounds 6 >"$file-wall.txt"
    python3 -B tests/dd/b17.py "$file-wall.txt"
    taskset -c 0 python3 -B tests/dd/persistent.py --published --profile "$profile" --compare-routed --count 6 --rounds 3 --costs >"$file-trace.txt"
  done
done
```

## B16 matched 64 KiB responses

**Stock libcurl won every round median**, for 3 B and 64 KiB responses
on both fresh and reused connections. A stock outlier lifted its first
reused 64 KiB p95 above Goose. That result did not repeat. Keep libcurl
as the default. See the [complete rounds](docs/benchmarks/b16.txt) and
[isolated fresh recheck](docs/benchmarks/b16-guard.txt).

### Request latency

Median / nearest-rank p95 in milliseconds. Use the middle of the three
round medians and the middle of the three round p95s for each README
bar pair. Only the uninstrumented two-client run supplies those charts.

| Policy | Round | goose-https | DD/libcurl |
| --- | ---: | ---: | ---: |
| Fresh | 1 | 47.303 / 70.885 | 3.692 / 16.014 |
| Fresh | 2 | 45.531 / 82.428 | 3.546 / 12.001 |
| Fresh | 3 | 44.772 / 52.344 | 3.738 / 11.178 |
| Reused | 1 | 10.064 / 14.824 | 0.883 / 28.768 |
| Reused | 2 | 10.045 / 11.749 | 0.793 / 6.469 |
| Reused | 3 | 9.375 / 11.908 | 0.808 / 2.713 |

Same [host, toolchain and fixture as B15](#b15-matched-64-kib-responses).
Linux x64 Xeon Platinum 8370C, four-CPU quota. Direct goosew v2026.6-5
Wasm64 `-O2` → wtime-aot v0.15.0 x64 with guard pages. DD ca6dff2,
libcurl 8.14.1 / OpenSSL 3.5.7, Python 3.12.14 / OpenSSL 3.5.8 peer.
Each round starts new workers with one checked warm-up and 24 timed
requests per cell. Both clients use the same 149-root file, P-256 chain,
hostname, TCP_NODELAY, X25519, TLS 1.3 AES-256-GCM and binary POST.
Stock may cache the CA file. Goose rereads it on every request.
Count 25 verified handshakes or one with opt-in serial reuse. No
resumption. Measure submission through the complete checked reply.
The peer sends the 65,536-byte body plus headers in one write across five
records. Exclude worker startup, DD JSON and queues. Host load varied.
Cross-run wall-time differences from B15 do not establish a speedup.

### Why the previous path was restored

- The [fresh guard](SPEC.md#b16-fresh-handshake-guard-and-acceleration-boundary)
  repeated B15's regression. In five CPU-pinned, three-arm rounds, the
  middle paired median favored the earlier byte comparison by 0.646 ms
  fresh at 64 KiB. B15 led by 0.066 ms reused. Prefer the earlier
  fresh path. Its release worker matches e8c98dd byte for byte,
  5,718,479 bytes, SHA-256
  `b5bab3a99c21491d2eb7b1e49832c93005e9a5c3c03a44bf8c3550154daf3957`.
- On the restored path, the middle of three instrumented round medians
  for a fresh 64 KiB reply was 15.036 ms in issuer signature checking
  and 13.886 ms in CertificateVerify. For reuse, opening records took
  8.886 ms versus 8.984 ms for the entire body feed. Reading and
  checking trust took 1.684 ms. These are separate medians with nested
  spans, so do not sum them or subtract them from uninstrumented times.
- The [benchmark-only variant](SPEC.md#record-staging-experiment) avoided
  two copies on 16,470 of 65,688 wire bytes per reused 64 KiB reply at
  the median. Other records crossed reads. Median paired savings were
  2.578 µs at receive and 3.079 µs at staging. Its uninstrumented fresh
  paired median lost to e8c98dd in four of seven rounds and B15 in four
  of five. It also lost on reuse in four of seven and four of five.
  It is excluded from normal builds. Exploratory plaintext borrowing
  and Wasm outlining also failed to show a consistent win.
- The [provider probe](tests/dd/accelerator.py) independently reproduced
  missing `gslc_cpu_crypto` and `gslc_gcm_blocks` on both pinned linkers.
  The next actionable dependency is reviewed direct AOT support for the
  provider's feature detection and bulk operations. Both signatures and
  AES-GCM remain unchanged. Production would also require independent
  cryptographic and native runtime review.

### Repeat B16

Use the [README setup](README.md#reproduce-the-comparison), a full
checkout and the same x86-64-v4 target for historical binary checks.
Run each command alone. The three-arm driver uses all six client orders.
For the original five-round guard, use the [acaff70 command](SPEC.md#b16-fresh-handshake-guard-and-acceleration-boundary).
There `goose` is B15 and `before` is e8c98dd. Below, `--compare-b15`
sets `before` to B15 and `--compare-snapshot` sets it to e8c98dd.

```sh
python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --compare-b15 --costs
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 7 --borrow-records --compare-snapshot
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 5 --borrow-records --compare-b15
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --borrow-records --compare-snapshot --costs
python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --borrow-records
python3 -B tests/dd/accelerator.py  # expected blocked status 77 on these pins
```

### Local checks at 1c3a4d8

Both fast and release passed the direct protocol, [record integrity](SPEC.md#tls-record-integrity-gate),
wtime host boundary, DD reference and comparison, installed CA,
serial, persistent, instrumented worker, managed policy and staged JS
fetch tests. These include malformed certificates, bounds, cancellation,
deadline, rotation, revocation and no-replay cases. The benchmark-only
worker passed the published transfer checks with and without counters.
Independent vector regeneration used cryptography 50.0.0.

The active Debian policy test ran with `--candidate-only`. The stock
default-trust chroot test requires libssl3t64 3.5.10-1~deb13u1. This host
has 3.5.7. The explicit-CA stock comparisons above ran normally.
[GitHub Actions](https://github.com/mewhhaha/goose-https/actions/runs/50044979180)
could not start either job due to account billing. This is local evidence.
No live resolver, deployment, independent security audit or production
trust and durability approval is implied.

## B15 matched 64 KiB responses

**Stock libcurl won every latency comparison in the three two-client
rounds.** The page comparison improved CA checking. There is no reliable
end-to-end latency win over the previous Goose build. Production stays on
libcurl.

### Reproduce

Use the [direct toolchain](README.md#run-the-tests) and
[DD build dependencies](README.md#independent-dd-reference). Use a full
checkout with the [candidate](https://github.com/mewhhaha/goose-https/tree/a6dc687f43337905e989df60639f7893f6de5b07)
and [control](https://github.com/mewhhaha/goose-https/tree/e8c98dded14feb73b0f8314c13ff5712625bb3d7)
commits. The driver rebuilds the control and checks the SHA-256 of the native
x86-64-v4 binary. Other CPU targets may fail that check.
Run the commands separately without other benchmarks.

```sh
python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3
python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --compare-snapshot
python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --compare-snapshot --costs
taskset -c 0 python3 -B tests/dd/persistent.py --published --profile release --count 24 --rounds 3 --compare-snapshot
```

[All round summaries](docs/benchmarks/b15.txt) include the 3 B control,
CPU time, descriptor counts, peak RSS and two independent runs of the
last command. Only the first command supplied the B15 graphs. Each
graph shows the median of three per-round medians and the median of
three per-round p95s, calculated separately. The p95 is observation 23
of 24 after sorting. These summaries do not estimate a pooled p95.

- Linux x86-64 6.18.64, Xeon Platinum 8370C, four-CPU quota. The VM
  varied in speed. The first three commands used normal scheduling.
  CPU 0 affinity on the last command applies to all clients and the server.
- Direct goosew v2026.6-5 Wasm64 `-O2`, wtime-aot v0.15.0 x64 with
  guard pages and the [pinned trusted linker](tests/wtime/check.py).
  The [provider pins](scripts/prepare.py) and algorithms did not change.
- [DD ca6dff2](tests/dd/stage.py), libcurl 8.14.1 (Debian
  8.14.1-2+deb13u7) using OpenSSL 3.5.7. Python 3.12.14 with OpenSSL
  3.5.8 as the server. Both clients use the same local P-256 chain and
  identical 149-root file from [Debian 20250419+deb13u1](tests/dd/distro.py)
  plus the generated fixture CA. Stock can use its CA cache. Goose reads
  and checks all bytes on every request.
- [B7](SPEC.md#b7-single-owner-http-persistence) sends the same three-byte
  POST on both arms with TCP_NODELAY, HTTP/1.1, X25519 and TLS 1.3
  AES-256-GCM. One server write returns the headers and all 65,536 body
  bytes in five application records. Time from command submission through
  the checked binary reply. Exclude worker startup, DD JSON and queues.
  Each arm gets one excluded warm-up, then 24 timed requests per round.
  Verify 25 full handshakes for fresh connections or one for opt-in
  serial reuse, with no TLS resumption or replay.

### Two-client results

Per-round median / p95 in milliseconds. Alternate client order within
each round. Workers and connections start over each round.

| Policy | Round | goose-https | DD/libcurl |
| --- | ---: | ---: | ---: |
| Fresh | 1 | 68.442 / 111.846 | 5.229 / 10.844 |
| Fresh | 2 | 57.556 / 153.382 | 4.626 / 8.923 |
| Fresh | 3 | 58.653 / 85.189 | 4.005 / 11.504 |
| Reused | 1 | 14.865 / 19.918 | 1.383 / 2.793 |
| Reused | 2 | 14.380 / 18.563 | 1.279 / 3.509 |
| Reused | 3 | 10.881 / 12.821 | 0.991 / 2.058 |

Peak worker RSS at the final response was 8,720–8,728 KiB fresh and
8,240–8,244 KiB reused for Goose, against 9,592 and 9,528–9,532 KiB for
the stock fixture. This includes shared pages and runtime overhead.
It does not measure total deployment memory. The release worker grew by
28,672 bytes to 5,747,151 bytes. A separate replay of the original
72c9b49 code on this VM yielded 64.551 vs 8.041 ms fresh and 21.322 vs
2.140 ms reused at the median. Cross-run timings vary too much to infer
a speedup from the older README.

### What changed

The [exact comparison](integrations/dd/trust.goose) checks 4096-byte
pages in owned 64-bit words and the final suffix bytewise. No additional
trust decision is cached. See [B15](SPEC.md#b15-exact-installed-ca-comparison-and-b7-replay)
for the mutation and rotation tests. The signed publication path is
unchanged.

The three-client control rotates all six execution orders. Positive
paired differences mean Goose saved time relative to e8c98dd. The
uninstrumented median differences in ms were +22.742, −1.226, +1.742
fresh and −0.579, +0.657, −1.123 reused. In six additional CPU 0 rounds
the reused paired medians improved by 0.263–1.242 ms, but five fresh
rounds regressed by 2.713–5.104 ms. The sixth improved by 2.659 ms.
Guard against a fresh-handshake regression before rollout.

In the separate three-round diagnostic, the comparison itself was
faster in 125 of 144 pairs, with a median saving of 217–468 µs across
the six 64 KiB cells. The complete trust acquisition saved 82–873 µs
at the paired median. The following ranges are candidate per-round
medians in ms. Timers overlap.

| Stage | Fresh | Reused |
| --- | ---: | ---: |
| Full trust acquisition | 1.518–1.589 | 1.025–1.341 |
| Issuer signature verification | 16.559–25.729 | Only at warm-up |
| TLS CertificateVerify | 18.041–24.303 | Only at warm-up |
| Authenticated record opens | 9.881–11.787 | 9.738–10.859 |
| HTTP framing | 0.007–0.008 | 0.006–0.007 |

### Acceleration boundary

Forcing x86-64-v4 produced the same worker as native targeting on this
CPU. Exploratory size, profile-guided and Wasm outlining controls did
not establish a repeatable improvement in both policies. Keep the
original compiler settings.

At B15 the [optional provider probe](https://github.com/mewhhaha/goose-https/blob/acaff70e0c7ec9f0b9093646afa70e412ad7cbbf/tests/dd/accelerator.py) checked only feature
detection from bigmongoose v0.9.5 at 5fa62c6. It verifies the source
digest and never links C. Run `python3 -B tests/dd/accelerator.py`
after tool setup. Both the standalone and DD x64 linkers reject the
`env.gslc_cpu_crypto` import returning i32. Exit 77 means blocked.
Even a successful capability query would leave AES, carry-less multiply,
wide arithmetic and the complete verifier untested.

Next require independently reviewed direct-native support for provider
operations, including CPU feature detection, portable fallback within
the approved Goose provider, known answers, invalid tags, certificate
negatives, differential tests and side-channel assessment. Re-run B15
and the [security checklist](SECURITY_REVIEW.md). Do not remove either
signature check, substitute C or share authentication across leases.

### Verification at a6dc687

Both local direct profiles passed the HTTP, TLS and streaming suite,
wtime host boundary, independent DD reference and worker comparisons,
Debian package and rotation checks, serial and managed leases, installed
CA trace assertions and staged JS fetch. Candidate-only Debian policy
checks passed both profiles. The separate D8 stock system-default test
requires libssl3t64 3.5.10-1~deb13u1 and a disposable chroot. Its version
check stopped here on 3.5.7. This does not affect the explicit CA file
used in B15. [Hosted CI](https://github.com/mewhhaha/goose-https/actions/runs/50041420706)
could not start either job due to account billing. These are local results.
Independent review, deployment trust and platform durability remain open.

## Serial HTTP persistence (B7)

Warm worker comparisons on Linux x64 6.18.64, Xeon Platinum 8370C,
DD/libcurl 8.14.1, local OpenSSL 3.5.x, direct goosew and the trusted
wtime-aot backend. Use [B7](SPEC.md#b7-single-owner-http-persistence)
for the contract and [serial.py](tests/dd/serial.py) for DD JSON checks.

```sh
for profile in fast release
do
  python3 -B tests/dd/serial.py --profile "$profile"
  python3 -B tests/dd/persistent.py --profile "$profile" --count 48
  python3 -B tests/dd/persistent.py --profile "$profile" --count 5 --costs
done
```

Both arms use a persistent process, an excluded warm-up request, matching
TCP_NODELAY, the same 149-root CA file and the same P-256 leaf, TLS 1.3
suite, X25519, exact POST fields and body, and response bytes. Alternate
the order. Time each command through receipt of its complete binary result.
Exclude worker startup, shutdown, DD JSON and queueing. No TLS resumption.
Each **fresh** series must use 49 separate connections per client. Each
**reused** series must use one connection including warm-up. Each pair
uses the same HTTP persistence semantics. Only compare clients within
a row. Stock permits its CA cache. Goose rechecks the file every time.
The bundle stays fixed for these measurements.

Medians and p95 in milliseconds, 48 samples per cell without probes.

| Profile | Response | Connection | Goose median / p95 | libcurl median / p95 |
| --- | --- | --- | ---: | ---: |
| release | 3B | fresh | 29.870 / 35.855 | 2.332 / 4.248 |
| release | 3B | reused | 1.924 / 2.301 | 0.217 / 0.444 |
| release | 64KiB | fresh | 35.452 / 38.489 | 2.580 / 3.687 |
| release | 64KiB | reused | 8.281 / 19.892 | 0.515 / 2.488 |
| fast | 3B | fresh | 38.046 / 45.835 | 2.437 / 3.522 |
| fast | 3B | reused | 1.733 / 2.391 | 0.221 / 0.519 |
| fast | 64KiB | fresh | 44.967 / 51.973 | 2.505 / 3.050 |
| fast | 64KiB | reused | 8.984 / 12.370 | 0.655 / 0.839 |

In separate instrumented runs each fresh connection performed one issuer
signature check and one CertificateVerify check. A reused connection
performed both checks at establishment and no new handshake. Every
request still acquired trust. Goose returned to five descriptors for
fresh exchanges and held six in each reuse series. The release build
took 0.452 s in goosew, 1.796 s to build the linker and 0.422 s in native
translation for 5,689,631 bytes. Fast took 0.292, 1.451 and 0.241 s for
3,136,063 bytes. Downloads excluded.

This measures one authority with a direct issuer. Production chain depth,
multi-realm scheduling, shared pools, tail latency under load and active
system policy require separate evidence. The warm result still trails
stock materially. Keep the established backend and independent review gate.

## Reused worker trust (B6)

Measured [bb9bc16](https://github.com/mewhhaha/goose-https/tree/bb9bc16d9a216f16a48240009c6727db387592df)
on Linux x64 6.18.64, Xeon Platinum 8370C, DD/libcurl 8.14.1 and OpenSSL
3.5.8. Use the pinned toolchain and Debian package from [D6](SPEC.md#d6-installed-linux-ca-bundle-policy).

```sh
for profile in fast release
do
  python3 -B tests/dd/bench.py --profile "$profile" --installed --nodelay on --count 12
  python3 -B tests/dd/bench.py --profile "$profile" --installed --nodelay on --count 12 --costs
done
python3 -B tests/dd/bench.py --profile release --installed --nodelay on --count 60
```

Each trio reads one identical 149-entry CA file, the pinned Debian set plus
a generated P-256 authority. B2's exact POST, checks on the response,
TCP_NODELAY and fresh TLS 1.3 handshakes apply. No connection or session
reuse. Cold includes startup and teardown. Warm uses the same worker after
one excluded, checked import. Cycle through all six arm orderings. Stock
retains the easy handle through DD resets. Both installed stock arms
select only this CA file and clear CAPATH. `curl` permits the default
libcurl CA cache and `curl-reload` sets CURLOPT_CA_CACHE_TIMEOUT to zero.
Stock's default cache may defer observing a replacement. The file stays
fixed for timing. Rotation tests use fresh stock processes. Goose checks
all bytes at every dispatch. No peer authorization decision is cached.

Release timings in ms, median / p95, 60 samples per cell without probes.

| Reply | Process | Goose | curl | curl-reload |
| --- | --- | ---: | ---: | ---: |
| 3 B | cold | 48.77 / 59.84 | 21.09 / 30.26 | 20.90 / 28.36 |
| 3 B | warm | 32.03 / 50.62 | 2.39 / 3.09 | 9.26 / 16.02 |
| 64 KiB | cold | 53.85 / 89.53 | 21.50 / 38.10 | 21.30 / 29.13 |
| 64 KiB | warm | 35.10 / 37.20 | 2.52 / 4.67 | 9.14 / 10.00 |

Goose held five descriptors after every warm exchange. Resident high
water after warm-up stayed at 7,480 KiB for 3 B and 7,660 KiB for 64 KiB.
This measures a single worker, outside the DD queue. Compare to the
historical 54.93 ms B5 warm 64 KiB sample with caution. The two revisions
were measured separately. Production workload latency remains an open gate.

Separate 12-sample runs in both profiles. Left columns are uninstrumented
64 KiB transfer medians in ms. The final two columns come from separate
instrumented binaries and include the file open, read, close, comparison
and validation on a miss. The final copy into TLS is timed separately.

| Profile | Process | Goose | curl | curl-reload | Trust acquisition | TLS pool copy |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| fast | cold | 61.58 | 20.69 | 20.24 | 20.28 | 0.086 |
| fast | warm | 39.99 | 2.41 | 9.93 | 1.19 | 0.049 |
| release | cold | 54.68 | 21.12 | 21.05 | 17.79 | 0.092 |
| release | warm | 35.57 | 2.25 | 9.90 | 1.56 | 0.052 |

The instrumented runs require 154 certificate parses on import and five
on every hit. Each exchange still checks both signatures. Release warm
64 KiB medians were 10.08 ms in chain verification, 9.98 ms for
CertificateVerify and 5.85 ms feeding the response. Four P-256 multiplication
medians inside verification sum to 18.70 ms. Improving cryptography requires
independent review and differential testing. No cryptographic source changed.

Cold release compilation took 0.307 s direct goosew, 1.469 s private
linker build and 0.417 s native translation for 5,627,525 bytes. Fast took
0.270, 1.289 and 0.241 s for 3,111,173 bytes. Downloads are excluded.
Shared-host noise, one short chain, local file cache and loopback traffic
limit generalization. Run [D7](SPEC.md#d7-worker-owned-trust-generations)
for correctness and concurrent rotation. Keep [review](SECURITY_REVIEW.md)
and production performance gates separate.

## Installed CA file (B5)

Historical baseline at `b10e2e4`. Current commands run B6 above.
At that revision run `python3 -B tests/dd/bench.py --profile release --installed --nodelay on --count 12`.
Repeat with `--profile fast` and rerun both with `--costs` for stage
timing. Each arm reads the same 149-entry PEM file containing the
148 pinned Debian roots and a generated private CA. Each transfer
opens a new loopback TLS 1.3 connection with verification, no session
resumption and no CA cache. The warm case retains processes after
one warm-up and alternates order. The cold case includes process
startup and teardown. B2's matched POST, identity offer and exact
result checks apply. These are transport timings outside the DD event
loop. They exclude fixture generation and queueing.

Medians in ms for 12 exchanges per arm with stage instrumentation off.
Local Intel Xeon Platinum 8370C, Linux x64 6.18.64, libcurl 8.14.1,
OpenSSL 3.5.8. Small samples on a shared host give noisy tails.

| Reply | Process | Release Goose | Stock | Fast Goose | Stock |
| --- | --- | ---: | ---: | ---: | ---: |
| 3 B | cold | 51.03 | 22.65 | 69.83 | 23.44 |
| 3 B | warm | 47.56 | 11.52 | 56.98 | 11.20 |
| 64 KiB | cold | 57.47 | 22.28 | 68.04 | 21.92 |
| 64 KiB | warm | 54.93 | 10.91 | 61.40 | 9.27 |

Warm 64 KiB release p95 was 69.85 ms for Goose and 20.55 ms for stock.
Resident high water for this Goose series stayed at 7,396 KiB and its
descriptor count at five. Cold direct build times in seconds were
0.696 goosew, 1.716 private linker build and 0.424 native translation
for a 5,582,051-byte release executable. Fast took 0.289, 1.624 and
0.259 seconds for 3,094,435 bytes. Tool downloads were excluded.

On the separate instrumented release run, warm 64 KiB medians were
17.65 ms reading and validating the snapshot, 2.80 ms building the TLS
root pool, 10.55 ms checking the chain, 10.41 ms for CertificateVerify
and 6.10 ms processing response records. The four P-256 multiplication
medians summed to 19.38 ms inside those verification spans. The loader
and TLS configuration each parse all 149 roots. The harness checks 303
total certificate parses and one of each signature check. Future work
could build an immutable pool in the supervisor off the event loop.
Require independent review of source ownership, invalidation and
distrust updates before any production reuse. Recheck time and the entire selected
path at every handshake.

## Certificate verification profile (B4)

For the initial breakdown at `38df1a7`, run
`python3 -B tests/dd/bench.py --profile release --nodelay on --costs --count 12`
and repeat with `--profile fast`. Use the B3 instructions below to include
the share controls. The instrumentation labels one P-256 issuer signature
and one TLS CertificateVerify per exchange. It aborts if either count
changes or inner stages exceed the enclosing span. The original path
copies each public key twice and parses the leaf once just for expiry.
For the pinned TLS return-value changes and the timing limits see B3.

Warm 64 KiB medians in ms before removing redundant work, 12 transactions
per arm on the B3 machine. A column's nested medians need not sum.

| Stage | Release chain | Release CV | Fast chain | Fast CV |
| --- | ---: | ---: | ---: | ---: |
| Signature call | 10.088 | 10.698 | 12.351 | 11.981 |
| Curve construction | .072 | .069 | .117 | .101 |
| Signature DER conversion | .002 | .001 | .002 | .002 |
| Point and scalar decoding | .009 | .009 | .009 | .008 |
| Scalar preparation and generator | .200 | .242 | .266 | .245 |
| Generator multiplication | 4.775 | 4.935 | 5.567 | 5.828 |
| Peer multiplication | 4.775 | 4.926 | 5.815 | 5.522 |
| Add and affine conversion | .246 | .225 | .255 | .262 |

Release chain validation totaled 10.298 ms, including leaf parsing .031,
root parsing .013 and path checks .045. Recovering the expiry separately
took .018 ms. Parsing the leaf for CertificateVerify took .016 ms.
Four multiplications account for about 19.4 ms across both signatures.
The generator is the same, but the scalars, peer points and signed inputs
are different. Caching acceptance across signatures would be incorrect.

The D5 check repeated the release command above with
`--compare-verification --count 3` on the explicit DER path. Warm 64 KiB
medians were 35.78 ms for instrumented Goose and 2.55 ms for stock DD.
Chain and CertificateVerify took 10.14 and 10.62 ms. The four multiplication
medians summed to 19.31 ms. This small run corroborates the roughly 20 ms
cost. It cannot establish a speed change or constant-time behavior.
The new PEM mode was outside this timing comparison. Independent review
of the crypto and trust implementation remains a production gate.

The smallest useful upstream boundary for a larger gain is bigmongoose's
`ecdsa_verify_digest` after point and scalar validation. Evaluate an
independently reviewed joint multiplication for `u1 G + u2 Q` there,
retaining the existing decoding, validation and infinity rejection.
Compare against both independent P-256 vectors and the original verifier
for invalid inputs and edge cases on each direct target. Do not fork field
arithmetic in the transport. Native DD threads would allow concurrency
but would leave these serial per-handshake operations in place.

### Original and current certificate processing

Run the following for each profile. Both use the same B2 loopback fixture
and B3 ClientHello changes. The `reparse` arm reverses only
[verification-inputs.patch](scripts/verification-inputs.patch). All three
arms use fresh connections, peer validation and matched TCP_NODELAY. The
24 rounds cycle the six possible client orders four times.

```sh
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-verification --count 24
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-verification --count 24 --costs
```

The instrumented jobs counted eight X.509 parses per transaction in the
original arm and six in the current arm, including root loading. Passing
back the expiry from a successful path check eliminates one. A stable
single scan of possible issuers eliminates the other on this fixture.
Nonpreferred matching candidates need a temporary list of indices when
there is an authority key identifier. The tests also cover multiple keys
with the same issuer name and absence of an identifier. The per-signature
key extraction count dropped from two to one. Exactly one issuer signature
and one CertificateVerify were checked in every measured handshake.

In warm release 64 KiB samples the median issuer scan dropped from 29.51 to
17.67 µs. The original expiry-only parse took 19.10 µs. The new path has
no such call. The four multiplication medians were 5.314, 5.140, 5.047
and 5.018 ms. Chain validation and CertificateVerify totals were 11.260
and 10.976 ms. There is little scope to recover that time through parsing.

Uninstrumented median / nearest-rank p95 in ms on the B3 machine. The
last column shows paired median original minus current in ms and the
number of faster current transfers out of 24.

| Profile | Reply | Worker | Original | Current | DD libcurl | Difference ms / faster |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| release | 3 B | cold | 33.16 / 40.72 | 33.24 / 44.36 | 14.81 / 17.76 | 0.083 / 12 |
| release | 3 B | warm | 31.42 / 36.13 | 30.82 / 36.22 | 2.43 / 3.90 | 0.983 / 13 |
| release | 64 KiB | cold | 39.44 / 50.36 | 38.87 / 50.60 | 14.84 / 28.31 | 0.626 / 13 |
| release | 64 KiB | warm | 39.73 / 53.37 | 39.69 / 45.91 | 3.26 / 6.66 | 0.259 / 12 |
| fast | 3 B | cold | 39.24 / 53.97 | 38.58 / 53.63 | 15.13 / 41.28 | 1.693 / 14 |
| fast | 3 B | warm | 35.54 / 40.93 | 37.15 / 53.22 | 2.63 / 6.01 | -1.783 / 7 |
| fast | 64 KiB | cold | 46.33 / 69.76 | 45.77 / 49.57 | 15.49 / 27.16 | 0.556 / 15 |
| fast | 64 KiB | warm | 40.95 / 47.08 | 41.51 / 47.20 | 2.90 / 4.01 | -0.276 / 11 |

The reduction in repeated work is measurable. End-to-end results are
mixed. Warm fast 3 B slowed in this run and warm release 64 KiB was
faster in only half of the pairs. These runs establish no reliable
latency improvement. Recheck both profiles when updating the dependencies.

## TLS and buffer probes (B3)

For the initial breakdown at `38df1a7`, run
`python3 -B tests/dd/bench.py --profile release --nodelay on --costs --count 12`.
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
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-shares --count 24
python3 -B tests/dd/bench.py --profile release --nodelay on --compare-shares --costs --count 24
```

Four clients use each of the 24 orders once. The original arm reverses
both share patches. The single arm keeps [share-public.patch](scripts/share-public.patch)
to serialize the existing public bytes into the fallback. The current
client also applies [x25519-return.patch](scripts/x25519-return.patch).
It stores the fixed-size public point in a local before returning it as
a growable array. All AOT arms retain explicit trust. Only benchmark
builds may reverse these patches. The [first experiment at ec4573d](https://github.com/mewhhaha/goose-https/blob/ec4573de5998a0a792ee09b9354dee005b8633f8/BENCHMARKS.md)
compared just the first change.

Each round has a separate TCP connection and new verified handshake per
client under B2. The server requests X25519. Goose also offers a hybrid
share. The DD libcurl adapter uses its TLS library's offer list. This
measures service cost without forcing identical client algorithms.
New processes include startup and exit. Warm workers each get one
excluded warmup exchange. No TLS sessions, connection pools or acceptance
decisions are reused.

Uninstrumented run on the machine and tool versions below. Entries show
median / nearest-rank p95 in ms. The final column gives the median of
within-round differences (original minus current) and the number of
faster current transfers out of 24, computed before sorting.

| Profile | Reply | Worker | Original | Single | Current | DD libcurl | Saving ms / faster |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| release | 3 B | cold | 55.88 / 96.05 | 42.37 / 51.44 | 34.42 / 51.95 | 14.49 / 32.72 | 20.929 / 24 |
| release | 3 B | warm | 50.49 / 59.56 | 42.47 / 48.25 | 32.55 / 45.10 | 2.66 / 4.46 | 17.262 / 23 |
| release | 64 KiB | cold | 61.00 / 69.70 | 48.96 / 66.58 | 40.37 / 53.09 | 14.80 / 18.80 | 19.468 / 24 |
| release | 64 KiB | warm | 60.38 / 72.43 | 44.85 / 56.38 | 38.62 / 48.54 | 3.07 / 6.16 | 21.520 / 24 |
| fast | 3 B | cold | 51.86 / 61.05 | 45.58 / 49.60 | 35.86 / 38.71 | 13.99 / 18.08 | 16.432 / 23 |
| fast | 3 B | warm | 48.64 / 57.29 | 42.60 / 65.97 | 36.68 / 50.62 | 2.59 / 4.37 | 11.823 / 22 |
| fast | 64 KiB | cold | 61.75 / 70.02 | 54.38 / 69.25 | 44.13 / 77.29 | 14.98 / 21.55 | 16.305 / 22 |
| fast | 64 KiB | warm | 61.55 / 85.50 | 57.62 / 113.78 | 41.18 / 44.93 | 3.00 / 4.89 | 20.797 / 24 |

For warm release 64 KiB, the current client was faster than the single
control in 22 of 24 pairs, with a 6.685 ms median paired saving. Scheduling
noise is visible elsewhere. Fast cold 64 KiB p95 increased. The remaining
gap to libcurl is large. Current warm release 64 KiB stayed at 5 descriptors
and 6124 KiB peak RSS, with 24 minor faults. Libcurl used 6 descriptors,
8632 to 8704 KiB peak RSS and 421 minor faults. Both had zero major faults.
No extrapolation to production traffic.

The instrumented release run below shows median client spans in ms over 24
warm 64 KiB exchanges per arm. These times include probe overhead. They
cannot identify a specific code generation mechanism for the return cost.

| Span | Original | Single | Current |
| --- | ---: | ---: | ---: |
| Read trust file | .071 | .072 | .079 |
| Construct client | .741 | .763 | .868 |
| Parse trust roots | .040 | .041 | .041 |
| ClientHello | 20.367 | 11.498 | 2.461 |
| ML-KEM generation | .928 | 1.017 | 1.023 |
| ECDH generation | 9.652 | 10.123 | 1.057 |
| Construct fallback | 9.262 | .00051 | .00047 |
| Shared secret | .686 | .775 | .726 |
| Validate chain and identity | 10.232 | 11.037 | 11.233 |
| Verify handshake signature | 10.271 | 10.852 | 11.161 |
| AEAD seal | .031 | .032 | .032 |
| AEAD open | 5.863 | 6.084 | 6.509 |
| Allocate and copy records | .0051 | .0054 | .0048 |
| Append response, including growth | .0121 | .0120 | .0118 |

The current median included 66,178 bytes across protected record copies
and four appends for 65,536 response bytes. Both changes operate on public
outputs and introduce no new secret-dependent branch or lookup. The
benchmarks and vectors provide no independent side-channel assurance.
Trust and live connection caching remain outside the tested policy.

Cold direct build for the current uninstrumented driver with warm filesystem
cache, daemon off. Release took 0.276 s in goosew, 1.698 s for the trusted
linker and 0.396 s for AOT with a 5,054,876-byte ELF. Fast took 0.306 s,
1.340 s and 0.266 s respectively with a 2,764,028-byte ELF.

### Isolated trust and storage costs

The `--costs` command also builds [storage.goose](tests/dd/storage.goose)
as a separate direct Wasm64 → wtime-aot executable after the network run.
Two warmup pairs precede 100 samples in alternating order. The first pair
compares reading and parsing the one-root DER file with copying a previously
parsed pool. Both must yield identical pool bytes. This estimates the
opportunity in avoiding root setup alone. No connection consults this copy
and no verification decision is cached.

The second pair times clear plus four 16 KiB appends into a fresh growable
array or into a previously filled array. The benchmark verifies the entire
output after each timer stops. This includes growth and copying, excludes
teardown, and cannot identify allocator internals or hardware cache hits.
Values include clock overhead. The OS file cache was warm.

| Profile | Operation | First median µs | Second median µs | Median paired difference µs |
| --- | --- | ---: | ---: | ---: |
| release | Read and parse / copy | 72.553 | .349 | 72.115 |
| release | Fresh / refill | 1.814 | 1.854 | −.052 |
| fast | Read and parse / copy | 74.848 | .299 | 74.561 |
| fast | Fresh / refill | 2.021 | 2.101 | −.024 |

These small fixture costs and the absence of a clear refill benefit give
little reason to retain trust or response state across requests. Larger
trust stores, concurrent allocation and production cache invalidation
remain unmeasured. Continue to require host ownership of trust and policy.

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
