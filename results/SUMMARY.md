# Evaluation results

Profile `full`, 5 timed repeats after 1 warm-up per timed point; median and p95. Wall-clock run time 646.1 min.
Python 3.13.13, 11th Gen Intel(R) Core(TM) i5-11320H @ 3.20GHz (8 logical CPUs), SQLite 3.47.2, databases on btrfs. Git commit: 76b7a0502b8bb4d3549828fbacaad52a2b56a40c.
Each experiment's CSV and JSON metadata (configs, seeds, workloads) are alongside.

**Network.** HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.

## Run notes

The machine (a laptop) suspended three times during this run, from the system journal:
23:03 to 23:58 on 19 November, 00:14 to 07:38 and 07:58 to 08:05 on 20 November (IST),
8 h 26 min in all. The full run started at 22:24, after the quick profile (22:21 to 22:24,
no suspend), and finished at 09:10. It was active for about 2 h 20 min.

| Experiment | Wall clock | Asleep | Active |
| --- | --- | --- | --- |
| E1 | 3.3 min | 0 | 3.3 min |
| E2 | 552.0 min | 499.9 min | 52.2 min |
| E3 | 41.5 min | 6.3 min | 35.2 min |
| E4 | 10.0 min | 0 | 10.0 min |
| E5 | 39.2 min | 0 | 39.2 min |

- Timed samples use Python's `perf_counter`, a monotonic clock that does not advance while
  the machine sleeps, so suspended time is not counted in any latency or build time. The
  `duration_s` field in each JSON file is wall-clock time and does include it.
- A sample that straddled a suspend, or ran just after a resume, can still be an outlier. E2
  overlapped all three suspends and E3 the last one; E1, E4 and E5 overlapped none. In E2 only
  two points show unusual spread: the build at n = 65536 (p95/median 1.33) and the top-level
  merge (1.14). Every other E2 point stays within 1.06.
- E3's p95 is often several times its median, including at points that did not overlap a
  suspend. That comes from the queries themselves: ranges of the same width return very
  different numbers of records, depending on where they fall in the data.
- Databases were on btrfs on an NVMe disk (results/tmp), so SQLite's fsync had its real cost.
- To rerun without suspends: `systemd-inhibit --what=sleep:idle .venv/bin/python -m
  rangesse.eval.bench --full`. E2 and E3 are the ones worth repeating (about 1.5 h active).

## E1_storage: Storage per tuple vs n

| n | i2_bytes_per_tuple | index_to_payload_local | index_to_payload_remote | directory_bytes_per_record | directory_with_indexes_bytes_per_record |
| --- | --- | --- | --- | --- | --- |
| 1024 | 1121.1 | 1.05 | 1.153 | 100.0 | 212.0 |
| 2048 | 1239.1 | 1.16 | 1.212 | 102.0 | 210.0 |
| 4096 | 1357.0 | 1.271 | 1.297 | 98.0 | 200.0 |
| 8192 | 1475.0 | 1.381 | 1.394 | 97.0 | 200.5 |
| 16384 | 1593.0 | 1.492 | 1.498 | 99.2 | 204.8 |
| 32768 | 1711.0 | 1.602 | 1.605 | 96.9 | 200.1 |
| 65536 | 1829.0 | 1.713 | 1.714 | 97.4 | 200.4 |
| 131072 | 1947.0 | 1.823 | 1.824 | 97.1 | 200.2 |
| 262144 | 2065.0 | 1.934 | 1.934 | 97.0 | 200.4 |
| 524288 | 2183.0 | 2.044 | 2.044 | 97.2 | 201.0 |
| 1048576 | 2301.0 | 2.154 | 2.155 | 97.3 | 200.8 |

- Entry counts are exact: entries have a fixed size and their number depends only on n and x (I2) or on the distinct values (I1). Counts were checked against real builds for n in [1024, 2048, 4096, 8192, 16384].
- Storage is deterministic, so E1 has no repeats.

## E2_build: Build time, merge time per level, amortised ingest

| part | n | level | median_ms | p95_ms | median_us_per_tuple |
| --- | --- | --- | --- | --- | --- |
| build | 256 |  | 103.144 | 107.784 | 402.91 |
| build | 512 |  | 178.718 | 182.234 | 349.06 |
| build | 1024 |  | 393.142 | 398.686 | 383.93 |
| build | 2048 |  | 870.208 | 901.524 | 424.91 |
| build | 4096 |  | 2152.608 | 2204.57 | 525.54 |
| build | 8192 |  | 5092.138 | 5116.85 | 621.6 |
| build | 16384 |  | 11258.752 | 11518.962 | 687.18 |
| build | 32768 |  | 25840.099 | 26188.935 | 788.58 |
| build | 65536 |  | 56983.539 | 75803.465 | 869.5 |
| merge | 8192 | 0 | 5136.849 | 5268.351 | 627.06 |
| merge | 16384 | 1 | 11738.119 | 12065.635 | 716.44 |
| merge | 32768 | 2 | 26794.165 | 28473.373 | 817.69 |
| merge | 65536 | 3 | 60306.06 | 68499.852 | 920.2 |
| ingest_insert | 65536 |  |  |  | 30.54 |
| ingest_build | 65536 |  |  |  | 596.16 |
| ingest_merge | 65536 |  |  |  | 1774.68 |
| ingest_total | 65536 |  |  |  | 2393.32 |

- Merges: 16 batches of 4096 records, s = 2, cascading to the top level.
- Ingest: 16 batches of 4096 records, each inserted, built and consolidated (s = 4), as the scheduler would.
- Backend: CS in-process on SQLite, PCS state in SQLite (synchronous = FULL).

## E3_query: Query latency vs R, n and active indexes

| sweep | backend | i1_mode | route | n | R | k | total_median_ms | total_p95_ms | crypto_median_ms | cs_median_ms | transfer_median_ms | searches_per_query |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| n | sqlite | local | all | 1024 | 10 | 1 | 4.205 | 14.786 | 1.598 | 1.657 | 0.0 | 0.65 |
| n | sqlite | local | all | 4096 | 10 | 1 | 22.613 | 70.74 | 7.523 | 10.736 | 0.0 | 0.65 |
| n | sqlite | local | all | 16384 | 10 | 1 | 95.493 | 283.915 | 30.162 | 48.014 | 0.0 | 0.7 |
| R | sqlite | local | all | 65536 | 1 | 1 | 35.039 | 209.192 | 10.57 | 17.927 | 0.0 | 0.65 |
| R | sqlite | local | all | 65536 | 5 | 1 | 210.003 | 1007.139 | 63.236 | 112.397 | 0.0 | 0.7 |
| R | sqlite | local | all | 65536 | 10 | 1 | 350.723 | 1267.562 | 99.454 | 192.433 | 0.0 | 0.7 |
| n | sqlite | local | all | 65536 | 10 | 1 | 350.723 | 1267.562 | 99.454 | 192.433 | 0.0 | 0.7 |
| R | sqlite | local | all | 65536 | 20 | 1 | 417.59 | 1614.883 | 134.293 | 199.919 | 0.0 | 0.7 |
| R | sqlite | local | all | 65536 | 50 | 1 | 817.453 | 2988.284 | 258.278 | 404.31 | 0.0 | 0.9 |
| k | sqlite | local | all | 16384 | 10 | 1 | 66.362 | 195.313 | 20.937 | 33.275 | 0.0 | 0.7 |
| k | sqlite | local | scoped | 16384 | 10 | 1 | 66.987 | 213.517 | 21.1 | 33.395 | 0.0 | 0.7 |
| k | sqlite | local | all | 16384 | 10 | 2 | 57.394 | 166.728 | 14.892 | 46.778 | 0.0 | 1.4 |
| k | sqlite | local | scoped | 16384 | 10 | 2 | 33.6 | 98.704 | 10.452 | 17.025 | 0.0 | 0.7 |
| k | sqlite | local | all | 16384 | 10 | 4 | 58.673 | 158.913 | 14.235 | 76.597 | 0.0 | 2.7 |
| k | sqlite | local | scoped | 16384 | 10 | 4 | 16.766 | 58.158 | 5.185 | 8.519 | 0.0 | 0.7 |
| k | sqlite | local | all | 16384 | 10 | 8 | 67.713 | 154.838 | 14.294 | 152.199 | 0.0 | 5.35 |
| k | sqlite | local | scoped | 16384 | 10 | 8 | 10.692 | 25.833 | 3.002 | 5.659 | 0.0 | 0.7 |
| k | sqlite | local | all | 16384 | 10 | 16 | 61.125 | 183.132 | 13.096 | 203.857 | 0.0 | 10.55 |
| k | sqlite | local | scoped | 16384 | 10 | 16 | 4.782 | 14.336 | 1.331 | 2.408 | 0.0 | 0.7 |
| n | sqlite | remote | all | 1024 | 10 | 1 | 3.362 | 10.399 | 1.233 | 1.365 | 0.0 | 2.0 |
| n | sqlite | remote | all | 4096 | 10 | 1 | 17.089 | 54.563 | 5.506 | 8.427 | 0.0 | 2.0 |
| n | sqlite | remote | all | 16384 | 10 | 1 | 67.958 | 211.773 | 21.287 | 34.111 | 0.0 | 2.0 |
| R | sqlite | remote | all | 65536 | 1 | 1 | 25.439 | 97.431 | 7.404 | 13.373 | 0.0 | 2.0 |
| R | sqlite | remote | all | 65536 | 5 | 1 | 142.885 | 702.033 | 41.684 | 77.769 | 0.0 | 2.0 |
| R | sqlite | remote | all | 65536 | 10 | 1 | 290.233 | 836.11 | 85.109 | 157.283 | 0.0 | 2.0 |
| n | sqlite | remote | all | 65536 | 10 | 1 | 290.233 | 836.11 | 85.109 | 157.283 | 0.0 | 2.0 |
| R | sqlite | remote | all | 65536 | 20 | 1 | 418.181 | 1587.237 | 133.215 | 203.192 | 0.0 | 2.0 |
| R | sqlite | remote | all | 65536 | 50 | 1 | 818.15 | 2971.904 | 261.383 | 402.08 | 0.0 | 2.0 |
| k | sqlite | remote | all | 16384 | 10 | 1 | 66.133 | 193.781 | 20.268 | 33.872 | 0.0 | 2.0 |
| k | sqlite | remote | scoped | 16384 | 10 | 1 | 66.387 | 216.876 | 20.856 | 33.438 | 0.0 | 2.0 |
| k | sqlite | remote | all | 16384 | 10 | 2 | 58.521 | 163.148 | 15.385 | 48.582 | 0.0 | 4.0 |
| k | sqlite | remote | scoped | 16384 | 10 | 2 | 37.942 | 111.232 | 12.208 | 18.69 | 0.0 | 2.0 |
| k | sqlite | remote | all | 16384 | 10 | 4 | 61.773 | 156.062 | 14.902 | 82.72 | 0.0 | 8.0 |
| k | sqlite | remote | scoped | 16384 | 10 | 4 | 17.51 | 52.793 | 5.218 | 9.15 | 0.0 | 2.0 |
| k | sqlite | remote | all | 16384 | 10 | 8 | 66.474 | 161.554 | 14.068 | 165.97 | 0.0 | 16.0 |
| k | sqlite | remote | scoped | 16384 | 10 | 8 | 11.31 | 32.381 | 3.337 | 5.846 | 0.0 | 2.0 |
| k | sqlite | remote | all | 16384 | 10 | 16 | 65.581 | 188.358 | 14.699 | 259.1 | 0.0 | 32.0 |
| k | sqlite | remote | scoped | 16384 | 10 | 16 | 5.085 | 13.459 | 1.651 | 2.613 | 0.0 | 2.0 |
| n | http | local | all | 1024 | 10 | 1 | 6.808 | 16.008 | 1.139 | 1.336 | 3.634 | 0.65 |
| n | http | local | all | 4096 | 10 | 1 | 24.067 | 58.975 | 5.0 | 8.755 | 7.03 | 0.65 |
| n | http | local | all | 16384 | 10 | 1 | 82.512 | 241.248 | 20.405 | 33.051 | 17.81 | 0.7 |
| R | http | local | all | 65536 | 1 | 1 | 32.61 | 204.38 | 7.109 | 13.198 | 8.038 | 0.65 |
| R | http | local | all | 65536 | 5 | 1 | 169.738 | 833.886 | 39.811 | 76.13 | 30.903 | 0.7 |
| R | http | local | all | 65536 | 10 | 1 | 349.844 | 1069.143 | 88.154 | 162.113 | 57.439 | 0.7 |
| n | http | local | all | 65536 | 10 | 1 | 349.844 | 1069.143 | 88.154 | 162.113 | 57.439 | 0.7 |
| R | http | local | all | 65536 | 20 | 1 | 500.204 | 1963.239 | 132.519 | 204.268 | 80.635 | 0.7 |
| R | http | local | all | 65536 | 50 | 1 | 967.577 | 3728.539 | 257.679 | 407.376 | 159.728 | 0.9 |
| k | http | local | all | 16384 | 10 | 1 | 84.033 | 243.826 | 20.941 | 33.606 | 17.835 | 0.7 |
| k | http | local | scoped | 16384 | 10 | 1 | 82.056 | 244.867 | 20.089 | 32.737 | 17.255 | 0.7 |
| k | http | local | all | 16384 | 10 | 2 | 83.713 | 213.677 | 15.867 | 53.055 | 20.146 | 1.4 |
| k | http | local | scoped | 16384 | 10 | 2 | 42.811 | 122.163 | 10.105 | 16.539 | 10.035 | 0.7 |
| k | http | local | all | 16384 | 10 | 4 | 87.221 | 218.942 | 15.362 | 86.454 | 29.116 | 2.7 |
| k | http | local | scoped | 16384 | 10 | 4 | 25.804 | 68.455 | 6.139 | 8.718 | 7.194 | 0.7 |
| k | http | local | all | 16384 | 10 | 8 | 93.384 | 255.506 | 14.878 | 191.767 | 52.214 | 5.35 |
| k | http | local | scoped | 16384 | 10 | 8 | 16.001 | 37.27 | 3.144 | 5.798 | 5.01 | 0.7 |
| k | http | local | all | 16384 | 10 | 16 | 115.642 | 283.79 | 14.989 | 382.824 | 80.655 | 10.55 |
| k | http | local | scoped | 16384 | 10 | 16 | 11.997 | 36.515 | 1.808 | 3.265 | 5.812 | 0.7 |
| n | http | remote | all | 1024 | 10 | 1 | 14.335 | 31.919 | 2.384 | 2.928 | 7.869 | 2.0 |
| n | http | remote | all | 4096 | 10 | 1 | 33.4 | 89.108 | 7.359 | 11.978 | 10.506 | 2.0 |
| n | http | remote | all | 16384 | 10 | 1 | 98.264 | 484.074 | 23.108 | 40.872 | 20.791 | 2.0 |
| R | http | remote | all | 65536 | 1 | 1 | 34.476 | 136.862 | 6.957 | 13.257 | 9.193 | 2.0 |
| R | http | remote | all | 65536 | 5 | 1 | 174.719 | 857.196 | 39.372 | 78.924 | 33.391 | 2.0 |
| R | http | remote | all | 65536 | 10 | 1 | 368.88 | 1207.417 | 92.962 | 165.454 | 64.315 | 2.0 |
| n | http | remote | all | 65536 | 10 | 1 | 368.88 | 1207.417 | 92.962 | 165.454 | 64.315 | 2.0 |
| R | http | remote | all | 65536 | 20 | 1 | 520.881 | 2311.971 | 134.108 | 214.54 | 90.382 | 2.0 |
| R | http | remote | all | 65536 | 50 | 1 | 1072.063 | 4225.754 | 272.918 | 455.471 | 181.347 | 2.0 |
| k | http | remote | all | 16384 | 10 | 1 | 92.943 | 275.293 | 21.503 | 38.617 | 19.779 | 2.0 |
| k | http | remote | scoped | 16384 | 10 | 1 | 97.206 | 316.069 | 24.141 | 38.785 | 20.161 | 2.0 |
| k | http | remote | all | 16384 | 10 | 2 | 92.798 | 295.138 | 17.501 | 62.121 | 27.65 | 4.0 |
| k | http | remote | scoped | 16384 | 10 | 2 | 51.315 | 142.197 | 11.881 | 19.508 | 12.867 | 2.0 |
| k | http | remote | all | 16384 | 10 | 4 | 95.913 | 253.5 | 15.33 | 119.39 | 39.791 | 8.0 |
| k | http | remote | scoped | 16384 | 10 | 4 | 30.011 | 69.427 | 6.458 | 9.822 | 9.409 | 2.0 |
| k | http | remote | all | 16384 | 10 | 8 | 116.574 | 295.961 | 15.817 | 301.307 | 95.782 | 16.0 |
| k | http | remote | scoped | 16384 | 10 | 8 | 20.303 | 46.213 | 3.409 | 6.62 | 7.625 | 2.0 |
| k | http | remote | all | 16384 | 10 | 16 | 136.66 | 359.403 | 15.355 | 558.515 | 140.292 | 32.0 |
| k | http | remote | scoped | 16384 | 10 | 16 | 12.265 | 31.791 | 1.823 | 3.295 | 6.184 | 2.0 |

- HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.
- With k > 1 indexes the PCS queries them in parallel threads, so the parts are summed over threads and can add up to more than the total; 'other' can then be negative.
- Each point: warm-up queries, then the workload repeated 5 times; median and p95 over all timed queries.
- The local vs remote I1 and route all vs scoped trade-offs of section 12 are the i1_mode and route columns here.

## E4_fetch: Payloads fetched / true results

| skew | workload | fetch_policy | queries | true_results | fetched | overhead | median_overhead_per_query |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0.0 | fixed_width_1 | all_l2 | 100 | 6676 | 13602 | 2.037 | 1.969 |
| 0.0 | fixed_width_5 | all_l2 | 100 | 32693 | 69911 | 2.138 | 1.988 |
| 0.0 | fixed_width_10 | all_l2 | 100 | 63731 | 124525 | 1.954 | 1.899 |
| 0.0 | fixed_width_20 | all_l2 | 100 | 125484 | 269900 | 2.151 | 2.073 |
| 0.0 | fixed_width_50 | all_l2 | 100 | 300750 | 612930 | 2.038 | 1.827 |
| 0.0 | uniform | all_l2 | 100 | 484634 | 693984 | 1.432 | 1.345 |
| 0.0 | realistic | all_l2 | 100 | 145652 | 253952 | 1.744 | 1.775 |
| 0.0 | fixed_width_1 | live_only | 100 | 6676 | 6676 | 1.0 | 1.0 |
| 0.0 | fixed_width_5 | live_only | 100 | 32693 | 32693 | 1.0 | 1.0 |
| 0.0 | fixed_width_10 | live_only | 100 | 63731 | 63731 | 1.0 | 1.0 |
| 0.0 | fixed_width_20 | live_only | 100 | 125484 | 125484 | 1.0 | 1.0 |
| 0.0 | fixed_width_50 | live_only | 100 | 300750 | 300750 | 1.0 | 1.0 |
| 0.0 | uniform | live_only | 100 | 484634 | 484634 | 1.0 | 1.0 |
| 0.0 | realistic | live_only | 100 | 145652 | 145652 | 1.0 | 1.0 |
| 0.25 | fixed_width_1 | all_l2 | 100 | 6943 | 13312 | 1.917 | 1.939 |
| 0.25 | fixed_width_5 | all_l2 | 100 | 34237 | 62081 | 1.813 | 1.73 |
| 0.25 | fixed_width_10 | all_l2 | 100 | 68760 | 138759 | 2.018 | 1.848 |
| 0.25 | fixed_width_20 | all_l2 | 100 | 139179 | 296165 | 2.128 | 2.19 |
| 0.25 | fixed_width_50 | all_l2 | 100 | 330902 | 634544 | 1.918 | 1.795 |
| 0.25 | uniform | all_l2 | 100 | 512201 | 704838 | 1.376 | 1.407 |
| 0.25 | realistic | all_l2 | 100 | 153102 | 294912 | 1.926 | 1.808 |
| 0.25 | fixed_width_1 | live_only | 100 | 6943 | 6943 | 1.0 | 1.0 |
| 0.25 | fixed_width_5 | live_only | 100 | 34237 | 34237 | 1.0 | 1.0 |
| 0.25 | fixed_width_10 | live_only | 100 | 68760 | 68760 | 1.0 | 1.0 |
| 0.25 | fixed_width_20 | live_only | 100 | 139179 | 139179 | 1.0 | 1.0 |
| 0.25 | fixed_width_50 | live_only | 100 | 330902 | 330902 | 1.0 | 1.0 |
| 0.25 | uniform | live_only | 100 | 512201 | 512201 | 1.0 | 1.0 |
| 0.25 | realistic | live_only | 100 | 153102 | 153102 | 1.0 | 1.0 |
| 0.5 | fixed_width_1 | all_l2 | 100 | 6823 | 13442 | 1.97 | 1.896 |
| 0.5 | fixed_width_5 | all_l2 | 100 | 34947 | 70464 | 2.016 | 1.753 |
| 0.5 | fixed_width_10 | all_l2 | 100 | 72182 | 150210 | 2.081 | 1.875 |
| 0.5 | fixed_width_20 | all_l2 | 100 | 151505 | 295990 | 1.954 | 2.094 |
| 0.5 | fixed_width_50 | all_l2 | 100 | 352496 | 613928 | 1.742 | 1.573 |
| 0.5 | uniform | all_l2 | 100 | 523442 | 685114 | 1.309 | 1.333 |
| 0.5 | realistic | all_l2 | 100 | 148994 | 246784 | 1.656 | 1.792 |
| 0.5 | fixed_width_1 | live_only | 100 | 6823 | 6823 | 1.0 | 1.0 |
| 0.5 | fixed_width_5 | live_only | 100 | 34947 | 34947 | 1.0 | 1.0 |
| 0.5 | fixed_width_10 | live_only | 100 | 72182 | 72182 | 1.0 | 1.0 |
| 0.5 | fixed_width_20 | live_only | 100 | 151505 | 151505 | 1.0 | 1.0 |
| 0.5 | fixed_width_50 | live_only | 100 | 352496 | 352496 | 1.0 | 1.0 |
| 0.5 | uniform | live_only | 100 | 523442 | 523442 | 1.0 | 1.0 |
| 0.5 | realistic | live_only | 100 | 148994 | 148994 | 1.0 | 1.0 |
| 0.75 | fixed_width_1 | all_l2 | 100 | 6207 | 11638 | 1.875 | 1.79 |
| 0.75 | fixed_width_5 | all_l2 | 100 | 33431 | 70686 | 2.114 | 1.903 |
| 0.75 | fixed_width_10 | all_l2 | 100 | 72414 | 145350 | 2.007 | 1.796 |
| 0.75 | fixed_width_20 | all_l2 | 100 | 161262 | 272514 | 1.69 | 1.577 |
| 0.75 | fixed_width_50 | all_l2 | 100 | 364922 | 569090 | 1.559 | 1.408 |
| 0.75 | uniform | all_l2 | 100 | 524306 | 666882 | 1.272 | 1.432 |
| 0.75 | realistic | all_l2 | 100 | 133945 | 214016 | 1.598 | 1.643 |
| 0.75 | fixed_width_1 | live_only | 100 | 6207 | 6207 | 1.0 | 1.0 |
| 0.75 | fixed_width_5 | live_only | 100 | 33431 | 33431 | 1.0 | 1.0 |
| 0.75 | fixed_width_10 | live_only | 100 | 72414 | 72414 | 1.0 | 1.0 |
| 0.75 | fixed_width_20 | live_only | 100 | 161262 | 161262 | 1.0 | 1.0 |
| 0.75 | fixed_width_50 | live_only | 100 | 364922 | 364922 | 1.0 | 1.0 |
| 0.75 | uniform | live_only | 100 | 524306 | 524306 | 1.0 | 1.0 |
| 0.75 | realistic | live_only | 100 | 133945 | 133945 | 1.0 | 1.0 |
| 0.9 | fixed_width_1 | all_l2 | 100 | 5725 | 11502 | 2.009 | 1.744 |
| 0.9 | fixed_width_5 | all_l2 | 100 | 31529 | 61505 | 1.951 | 1.591 |
| 0.9 | fixed_width_10 | all_l2 | 100 | 70543 | 140078 | 1.986 | 1.806 |
| 0.9 | fixed_width_20 | all_l2 | 100 | 166489 | 270864 | 1.627 | 1.61 |
| 0.9 | fixed_width_50 | all_l2 | 100 | 368838 | 523904 | 1.42 | 1.337 |
| 0.9 | uniform | all_l2 | 100 | 521682 | 609360 | 1.168 | 1.264 |
| 0.9 | realistic | all_l2 | 100 | 116813 | 210432 | 1.801 | 1.898 |
| 0.9 | fixed_width_1 | live_only | 100 | 5725 | 5725 | 1.0 | 1.0 |
| 0.9 | fixed_width_5 | live_only | 100 | 31529 | 31529 | 1.0 | 1.0 |
| 0.9 | fixed_width_10 | live_only | 100 | 70543 | 70543 | 1.0 | 1.0 |
| 0.9 | fixed_width_20 | live_only | 100 | 166489 | 166489 | 1.0 | 1.0 |
| 0.9 | fixed_width_50 | live_only | 100 | 368838 | 368838 | 1.0 | 1.0 |
| 0.9 | uniform | live_only | 100 | 521682 | 521682 | 1.0 | 1.0 |
| 0.9 | realistic | live_only | 100 | 116813 | 116813 | 1.0 | 1.0 |

- One index of n = 16384 records per skew; local I1, route all.
- Counts are deterministic for a given dataset and workload, so E4 has no repeats.
- With live_only the PCS fetches only live matches, so overhead is 1 by construction.

## E5_tradeoffs: Delta vs freshness and query cost; rekeying cost

| part | delta_s | rekey_payloads | batches | active_indexes | mean_buffer_age_s | total_median_ms | total_p95_ms | merge_total_s | merge_us_per_record | bytes_down_per_record | bytes_up_per_record |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| delta | 10 |  | 360 | 6 | 5.0 | 316.043 | 1149.355 | 192.938 |  |  |  |
| delta | 30 |  | 120 | 6 | 15.0 | 385.038 | 850.319 | 149.326 |  |  |  |
| delta | 60 |  | 60 | 6 | 29.8 | 366.999 | 863.224 | 105.248 |  |  |  |
| delta | 120 |  | 30 | 6 | 59.8 | 352.487 | 794.435 | 98.539 |  |  |  |
| delta | 300 |  | 12 | 3 | 149.5 | 341.079 | 790.586 | 61.834 |  |  |  |
| rekey |  | False |  |  |  | 74499.85 | 74774.072 |  | 2273.6 | 4425.1 | 4779.0 |
| rekey |  | True |  |  |  | 102906.06 | 104689.181 |  | 3140.4 | 7581.1 | 7935.0 |

- Delta rows: records arrive at 20.0 per second for 3600 s of simulated time; every Delta the PCS builds a batch and consolidates (s = 4).
- Rekey rows: 8 batches of 4096 records, merged with s = 2.
- Local vs remote I1 and route all vs scoped: see E3.
