# B28 cold DD launch

**The combined gate failed in both profiles.** On this Linux x64 host
on 2026-12-19, both interpreted guests reached public readiness and
lost the partition grant before the first response. The connection
closed. Both native guests completed the entire lifecycle in that run.
A separate fast native run reached partition service at 2,776.55 ms
and failed to reach readiness in the expiry case by 3,087.27 ms.
Reliable cold service remains open.

| Combined run, ms from launch | Partition ready | Partition first reply | Expiry first reply | Result |
| --- | ---: | ---: | ---: | --- |
| [Release](combined-release.txt) interpreted | 2,891.74 | No reply | Unrun | Failed |
| Release native | 1,946.53 | 2,002.72 | 2,271.38 | Passed |
| [Fast](combined-fast.txt) interpreted | 2,448.73 | No reply | Unrun | Failed |
| Fast native | 2,389.44 | 2,451.73 | 2,258.54 | Passed |

All four isolation checks passed. Native lifecycle checks include
384 KiB incremental HTTPS, 10 complete responses compared to libcurl,
five rejected truncations, cancellation and supervisor loss with 16
transfers followed by recovery without replay. Each guest gets a new
fixture. The [runner](../../../tests/dd/combined.py) keeps ordinary
failures visible while running independent checks. It skips a guest's
lifecycle if isolation fails. Input errors, signals and timeouts abort.

## Where the interpreted guest spends time

Use the ordinary 25 s signed launch grant to observe the whole cold
path. This is a separate diagnostic. It cannot satisfy the 3 s lease.
Restore the same two-worker image, receive `first-version` twice on
the actual public route and join the server. Exclude the host build,
image generation and authority setup. Report the median of three new
launches per profile for each duration.

| Time in ms | [Release](release.txt) | [Fast](fast.txt) |
| --- | ---: | ---: |
| No launch hooks, ready | 2,087.72 | 2,974.60 |
| No launch hooks, through first reply | 2,797.35 | 4,145.02 |
| No launch hooks, next request | 16.20 | 28.69 |
| Traced JS compilation, both routes | 135.11 | 142.72 |
| Traced route preparation and validation, both routes | 670.75 | 802.40 |
| Traced synchronous setup, both routes | 1,953.21 | 2,229.67 |
| Within setup, module compilation | 780.04 | 801.61 |
| Within setup, guest initialization | 1,056.66 | 1,275.12 |
| First serving lane, module compilation | 329.73 | 439.87 |
| First serving lane, guest initialization | 572.31 | 699.65 |
| First serving lane, fetch | 18.77 | 16.05 |
| Next fetch on the same lane | 18.08 | 18.73 |

Within each traced launch the control lane compiled and initialized
twice. The serving lane compiled and initialized once on first use
and did neither on the next request. Stage intervals come from one
instance's clock. Lane measurements are durations. Sum paired stages
per launch before taking medians. Do not sum nested timings or compare
absolute timestamps between processes. Tracing and shared host load
affect elapsed times. Image preparation for the separate trust controls
overlapped some traced diagnostics. The runs without launch hooks
retain the ordinary mixed-response instrumentation. No startup number
is a [B17](../../../SPEC.md#b17-runtime-performance-target) score.

## Reproduce

Use the [direct build instructions](../../../README.md), goosew
v2026.6-5 and wtime-aot v0.15.0. Use the same signed local fixtures
as lifecycle.py. Run each command separately so the failure cannot
prevent collection of the independent traces.

```sh
python3 -B tests/dd/combined.py --profile release --vendored
python3 -B tests/dd/combined.py --profile fast --vendored
for profile in release fast; do
  python3 -B tests/dd/launch_profile.py --profile "$profile" --rounds 3
  python3 -B tests/dd/launch_profile.py --profile "$profile" --rounds 3 --untraced
done
```

The combined and untraced runs used the worker and server from
`478a301ab0f4286930d54bc80e18c5dec2dbb1c0` with the runner changes
in this checkpoint. The traced run used the same worker and server
at `1fc715e55d42cd5862126b66a157b70365e2ff33`. The inputs passed
vendored manifest checks. Comparing the complete private histories
requires `--sources LINUX CODECS SQLITE` instead of `--vendored`,
with these objects available respectively.

- goose-linux `cf2ab243fb5e868f842b7fd3a2e5df9bac649342`
- goose-codecs `94380025eb5b06cc889c7b591f65e02a17e7cf02`
- goose-sqlite `dbe93e56f897e47c2c8084ce982a833032fb070b`

[Additional controls](controls.txt) record 35 successful selected
commands at 1fc715e with the B25 serial test, plus both full active
trust comparisons at 478a301 in a network-isolated Debian container.
That stock trust oracle used OpenSSL 3.5.10. B17 uses 3.5.7.
These local checks exclude hosted CI, live deployment SQL, production
trust and time, platform durability and independent security review.
Keep the [release gates](../../../VERIFICATION.md) open.

## B32 outlined server build

On 2026-12-19 we checked whether the worker's existing compiler flag
`--wasm-outline` also helps the larger staged DD server. The
[paired change](outline.diff) compiles both servers from one staged
tree and verifies the B28 control hash. Each pair starts in alternating
order. Each launch has fresh disposable authority state, the same
two-worker image and two checked responses, followed by server join.
This uses the ordinary signed grant for diagnostics. None of the 24
launches produced a first reply within 3 s. The actual partition gate
above stays blocked.

| Interpreted launch | Build | ELF bytes | Ready p50 / p95, ms | Through first reply p50 / p95, ms |
| --- | --- | ---: | ---: | ---: |
| [Release](outline-release.txt) | Current | 61,399,340 | 2,451 / 3,224 | 3,338 / 4,185 |
| Release | Outlined | 46,571,820 | 2,361 / 2,682 | 3,371 / 3,665 |
| [Fast](outline-fast.txt) | Current | 20,823,324 | 3,648 / 3,661 | 4,950 / 5,013 |
| Fast | Outlined | 18,525,468 | 3,415 / 4,067 | 4,499 / 5,433 |

The p95 is the maximum of six launches per arm. Outlining reduced
binary size but improved first reply time in only two release pairs
and four fast pairs. Keep the server flags unchanged. These runs
carry no stock or warm transport score. Build times in the logs are
single observations.

Reproduce in a disposable checkout with the same direct tools and
vendored inputs. The measured base was
`b2a82c86697c8cb99f21003ed832d12a1d5970c5`.

```sh
set -eu
patch --batch --forward --fuzz=0 -p1 < docs/benchmarks/b28/outline.diff
for profile in release fast; do
  python3 -B tests/dd/launch_profile.py --profile "$profile" --untraced --rounds 6
done
```
