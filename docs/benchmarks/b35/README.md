# B35 DD worker profile

**The provider remains the primary constraint in three workloads.** In
both builds and all three traced rounds, the two verification spans plus
record operations exceeded stock's entire median for both fresh cases
and reused 64 KiB. At 3 B reused the largest measured costs were file
validation and connection I/O. There is no new performance win from
this diagnostic.

## Where the time went

Values in **µs**, median of three round medians, six warm requests per
arm per round. Each workload used the [same B17 contract](../../../SPEC.md#b17-runtime-performance-target)
with binary POST, matching TLS, full installed bundle, fresh or opt-in
serial reuse, and no session resumption. The peer verified seven
handshakes or one respectively. Full response checks, first commands,
worker CPU and RSS are in the [release](release-trace.txt) and
[fast](fast-trace.txt) logs. The candidate here is the selected provider
with additional clocks. The pinned control retains the original clock
set. The independent stock transport has no Goose clocks. Use
[uninstrumented comparisons](../b33/README.md) for speed claims.

| Release | Both signature checks | Record open | Of which AES counter work | Trust read | HTTP framing | Stock whole request |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 36,073.3 | 94.9 | 55.3 | 229.9 | 5.2 | 5,548 |
| 3 B reused | 0 | 13.5 | 7.5 | 155.3 | 4.0 | 220 |
| 64 KiB fresh | 41,324.6 | 11,252.5 | 9,924.2 | 214.2 | 7.0 | 6,980 |
| 64 KiB reused | 0 | 11,237.4 | 9,448.4 | 217.4 | 6.7 | 826 |

| Fast | Both signature checks | Record open | Of which AES counter work | Trust read | HTTP framing | Stock whole request |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 B fresh | 40,678.8 | 100.1 | 62.2 | 230.0 | 5.4 | 4,025 |
| 3 B reused | 0 | 14.9 | 8.5 | 186.5 | 3.9 | 218 |
| 64 KiB fresh | 40,672.8 | 11,343.5 | 9,878.6 | 260.7 | 7.1 | 5,258 |
| 64 KiB reused | 0 | 12,032.1 | 10,419.1 | 290.4 | 6.7 | 1,234 |

## Small reused requests

| Span, µs | Release | Fast |
| --- | ---: | ---: |
| Command after 20-byte prefix | 15.3 | 16.1 |
| Whole dispatch | 458.6 | 422.3 |
| Response writes before timing report and flush | 7.2 | 26.2 |
| Time outside these worker intervals | 83.8 | 65.2 |
| Trust read inside dispatch | 155.3 | 186.5 |
| Directory acquisition inside trust read | 26.6 | 30.1 |
| Open and first file check | 17.7 | 18.1 |
| Second file check | 11.0 | 10.8 |
| Host full-file and EOF comparison | 90.8 | 94.2 |
| Socket setup inside dispatch | 46.2 | 17.1 |
| Poll calls inside dispatch | 53.5 | 53.6 |
| Response decoder reset | 15.4 | 15.2 |

The driver measures elapsed time. It includes scheduling and waits.
The outside interval includes the command prefix, transfers across
the worker boundary, report generation and controller work. The
first three intervals partition the worker. They and the intervals
inside dispatch have separate medians, which cannot be added. Every
residual is computed on the same request before taking quantiles.
The [checker](../../../tests/dd/check_b17.py) rejects inconsistent
partitions, missing intervals and invalid archived traces. No payloads
or key material are reported.

The full-file comparison remains mandatory, even on a reused connection.
Any optimization must read each byte and EOF from the same authorized
regular file and preserve the rotation and expiry rules. A faster
provider requires the [direct runtime capabilities](../b34/README.md)
and independent security review.

## Reproduce

Use the [primary setup](../../../README.md#run-the-tests) and
[B33 host pins](../b33/aa/host.txt). The run used CPU 2 on the same
shared Linux x64 host on 2026-12-19, direct goosew v2026.6-5 memory64,
wtime-aot v0.15.0 x64 guard pages, fast -O0 baseline and release -O2.
The pinned 85f34d2 control and separate native DD/libcurl 8.14.1 +
OpenSSL 3.5.7 reference are checked in both traces.

```sh
set -eu
mkdir -p build
for profile in release fast
do
  taskset -c 2 python3 -B tests/dd/persistent.py --published --compare-b20 --profile "$profile" --costs --driver-costs --count 6 --rounds 3 > "build/$profile-driver.txt"
  python3 -B tests/dd/hotspots.py "build/$profile-driver.txt"
done
python3 -B tests/dd/check_b17.py
```

With the driver option off, all eight binaries matched their archived
[B20 digests](../b20/README.md) across the default and public-verifier
workers, cost and wall builds, and both profiles. The extra clocks
apply only to the requested disposable benchmark executable.
