# B43 confirmation on CPU 4

This used the [same commands and workload](../README.md#reproduce)
and the same guest settings, native hashes and trust inputs as CPU 2.
Separate [scheduler counters](scheduling.txt) cover the uninstrumented
commands. The 64 KiB reuse p95 in release and 3 B reuse p50 and p95 in
fast failed the 5% regression guard. Stock won all four cases.

The tables show p50 / p95 in ms, the medians of six round values.
The CPU tables also give peak RSS in KiB as the median of the six
worker high-water marks.

| [Release wall](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 50.5665 / 66.8975 | 23.8255 / 29.9700 | 4.7685 / 8.1700 |
| 3 B reused | 0.4665 / 2.6450 | 0.3680 / 2.1565 | 0.1780 / 0.9100 |
| 64 KiB fresh | 59.5445 / 85.4545 | 35.3710 / 50.6405 | 5.0980 / 10.1790 |
| 64 KiB reused | 10.6650 / 14.9125 | 11.0635 / 17.2205 | 0.6535 / 3.5190 |

| [Release CPU](release-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 49.1683 / 64.5777 · 8060 | 21.9388 / 27.3276 · 9300 | 3.2686 / 6.1738 · 9508 |
| 3 B reused | 0.3437 / 2.5571 · 7838 | 0.2712 / 1.3230 · 9080 | 0.1080 / 0.4993 · 9432 |
| 64 KiB fresh | 57.7845 / 83.8129 · 8172 | 33.7188 / 46.4374 · 9414 | 3.3861 / 7.6085 · 9592 |
| 64 KiB reused | 9.9558 / 14.6453 · 7942 | 10.2944 / 15.7139 · 9190 | 0.3895 / 1.9591 · 9528 |

| [Fast wall](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 61.2860 / 99.5965 | 28.2195 / 44.1900 | 4.5165 / 9.0025 |
| 3 B reused | 0.3800 / 1.6450 | 0.4200 / 1.9225 | 0.1730 / 0.9305 |
| 64 KiB fresh | 70.6790 / 101.1070 | 40.4775 / 52.3835 | 5.0875 / 10.5730 |
| 64 KiB reused | 12.5905 / 21.3275 | 13.1635 / 17.5915 | 0.7400 / 2.5810 |

| [Fast CPU](fast-wall.txt) | Current Goose | Trial | DD/libcurl |
| --- | ---: | ---: | ---: |
| 3 B fresh | 59.2060 / 83.4019 · 5860 | 26.7373 / 39.1351 · 6292 | 3.0607 / 7.6283 · 9508 |
| 3 B reused | 0.2872 / 1.5199 · 5160 | 0.2755 / 1.6455 · 5590 | 0.1016 / 0.4823 · 9432 |
| 64 KiB fresh | 68.3270 / 91.7219 · 5968 | 38.0897 / 47.2025 · 6412 | 3.5411 / 7.2324 · 9592 |
| 64 KiB reused | 12.2387 / 19.8237 · 5264 | 12.6514 / 17.1349 · 5704 | 0.4332 / 2.0278 · 9528 |

Separate [release](release-trace.txt) and [fast](fast-trace.txt)
diagnostics used three rounds of six warm requests. In release the
two fresh 3 B signature checks fell from 39.57 to 12.14 ms. Stock's
whole median was 5.00 ms. At 64 KiB reuse trial record handling took
9.27 ms, including 7.83 ms of AES counter work. Stock took 0.89 ms
for the whole request. Use the paired wall results for scoring.
