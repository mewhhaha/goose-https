# B39 time outside signatures and record protection

On 2026-12-19 the selected worker spent **13.91 ms on fresh 3 B TLS setup and cleanup**
in the release trace. Stock's whole request took 5.91 ms. This setup
measurement excludes signature verification and record sealing and
opening. A successful provider integration also needs fast ClientHello
construction, traffic key setup and cleanup.

These are call-site measurements on the verified DD loopback fixture.
They include scheduling and timing overhead. They do not predict the
latency of an accelerated provider. Use the [untraced four-workload
gate](../../../SPEC.md#b17-runtime-performance-target) for adoption.

## Where the worker spent time

Milliseconds on CPU 2, median of three round medians, six warm requests
per arm per round. Each subtotal comes from the same request before
calculating quantiles. Separate medians need not sum to the worker or
wall median. The detailed logs also include first commands, CPU and peak
RSS. Connection reuse is opt-in. The peer counted seven fresh handshakes
or one reused handshake and verified each binary POST.

| [Release](release-trace.txt) | Signatures | Seal and open | Setup and wipe | All timed TLS | Driver | Unassigned worker time | Whole stock |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 50.497 | 0.193 | 13.910 | 63.260 | 3.032 | 1.170 | 5.905 |
| 3 B reused | 0 | 0.032 | 0 | 0.032 | 0.752 | 0.080 | 0.728 |
| 64 KiB fresh | 42.815 | 12.173 | 11.620 | 66.660 | 4.306 | 1.058 | 6.943 |
| 64 KiB reused | 0 | 12.190 | 0 | 12.190 | 1.247 | 0.281 | 1.546 |

| [Fast](fast-trace.txt) | Signatures | Seal and open | Setup and wipe | All timed TLS | Driver | Unassigned worker time | Whole stock |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 52.836 | 0.143 | 14.379 | 66.378 | 2.718 | 1.562 | 5.784 |
| 3 B reused | 0 | 0.034 | 0 | 0.034 | 0.328 | 0.062 | 0.290 |
| 64 KiB fresh | 51.119 | 14.196 | 15.083 | 78.354 | 4.021 | 1.766 | 7.555 |
| 64 KiB reused | 0 | 12.573 | 0 | 12.573 | 1.105 | 0.179 | 0.859 |

On 64 KiB reuse, 10.09 ms in release went to AES counter work within
record opening, versus 0.0068 ms in HTTP framing. On 3 B reuse the
full trust check took 0.177 ms, including 0.100 ms for the full-file
comparison. There was no handshake on these warm reused requests.

## Repeat on CPU 4

The [release](repeat/release-trace.txt) and [fast](repeat/fast-trace.txt)
repeats used the same binary hashes as CPU 2. In release the fresh 3 B
setup and cleanup spans took 12.18 ms versus 5.07 ms for stock's complete
request. The 64 KiB fresh pair was 11.97 and 6.24 ms. Reused 64 KiB
record calls took 10.74 ms versus 1.04 ms for stock. In all three
rounds per CPU and profile the following observations held.

- Fresh setup and wipe alone exceeded the whole stock request median.
- The two signature checks and record calls combined exceeded the
  whole stock request median except on small reused requests.
- Reused requests had zero signature verification, setup or key wipe
  during steady use. The worker retires the lease after the run.

[CPU counters](scheduling.txt) show high steal time. The absolute
latencies varied, especially on 3 B reuse. Do not pool runs or score
these instrumented timings.

## Inside fresh setup

| Release, ms | 3 B | 64 KiB |
| --- | ---: | ---: |
| Client construction | 1.380 | 1.071 |
| ClientHello including both offered shares | 5.126 | 4.845 |
| Negotiated shared secret | 1.683 | 1.608 |
| Key schedule | 2.038 | 2.030 |
| Four traffic key installations | 1.501 | 0.893 |
| Both Finished computations | 0.759 | 0.825 |
| Connection wipe | 0.574 | 0.542 |

The client still builds the hybrid offer and negotiates X25519 on this
fixture. The key schedule includes derivation of the resumption secret.
No session tickets or resumption are used. The four installations are
the read and write handshake keys and application keys. Initial
placeholders and final key erasure stay inside construction and wipe.
No key material, connection state or verification results are shared.

The [probe](../../../tests/dd/handshake_costs.py) checks the prepared
handshake source digest before inserting clocks around existing calls
in a temporary benchmark build. It checks nesting and the fresh and reuse
invariants on each timed request. The driver column groups trust,
connect, receive buffer setup, poll, socket calls, command processing
and response writes. The remainder includes other TLS, parsing, policy
and worker overhead. The [outer interval](../b35/README.md) between
the driver's wall clock and the worker is separate. The logs contain
aggregated timings and counts. No transcript or key bytes are reported.

## Reproduce

Use the [direct setup](../../../README.md#run-the-tests) on Linux x64
with full history. These runs used goosew v2026.6-5 direct memory64
and wtime-aot v0.15.0 x64 guard pages, fast -O0 with baseline and release
-O2. Stock used DD ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae, GCC
14.2.0-19, libcurl 8.14.1 and OpenSSL 3.5.7. All arms used HTTP/1.1,
TLS 1.3 AES-256-GCM, the same P-256 chain, local fixture root plus
Debian 20250419+deb13u1 bundle, TCP_NODELAY and no session resumption.
The [control](../b20/README.md) reproduces the selected worker with
the previous clock schema. Stock measures the complete request
independently. Neither reference receives the new clocks.

```sh
for profile in release fast
do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --profile "$profile" \
    --compare-b20 --costs --driver-costs --tls-costs --count 6 --rounds 3 > "$profile-trace.log"
  python3 -B tests/dd/hotspots.py "$profile-trace.log"
done
python3 -B tests/dd/check_b17.py
```

Repeat with `taskset -c 4` in a separate run. With the option off,
ten prior executable SHA-256 values matched across
both profiles, covering wall and trace builds for the selected and
B20 public-verifier workers and the [B35 driver builds](../b35/README.md).
The [accelerated provider](../b36/README.md) and independent security
review remain open.
