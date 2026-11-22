# Evaluation results

Profile `full`, 5 timed repeats after 1 warm-up per timed point; median and p95. Wall-clock run time 667.5 min.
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

## E6_freshness: Freshness vs T; staging memory vs traffic; first index

| part | T_s | mode | median_age_s | p95_age_s | vehicles | records_per_s | mean_staging_tuples_per_region | max_staging_kb_per_region | max_rsu_buffer_kb | n_min | k_min | class | median_first_index_s | never_indexed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| freshness | 1 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 1 | pcs_only | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 2 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 2 | pcs_only | 2.0 | 5.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 5 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 5 | pcs_only | 4.0 | 7.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 10 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 10 | pcs_only | 6.0 | 12.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 20 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 20 | pcs_only | 12.0 | 21.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 40 | rsu_reads | 2.0 | 4.0 |  |  |  |  |  |  |  |  |  |  |
| freshness | 40 | pcs_only | 23.0 | 40.0 |  |  |  |  |  |  |  |  |  |  |
| staging |  |  |  |  | 10 | 2.0 | 23.9 | 128.3 | 7.2 |  |  |  |  |  |
| staging |  |  |  |  | 20 | 4.0 | 12.4 | 105.7 | 8.4 |  |  |  |  |  |
| staging |  |  |  |  | 40 | 8.0 | 10.7 | 53.4 | 14.4 |  |  |  |  |  |
| staging |  |  |  |  | 80 | 16.0 | 18.0 | 85.2 | 26.5 |  |  |  |  |  |
| first_index |  |  |  |  |  |  |  |  |  | 4 | 2 | quiet | 40.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 4 | 2 | busy | 40.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 16 | 3 | quiet | 40.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 16 | 3 | busy | 40.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 64 | 5 | quiet | 170.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 64 | 5 | busy | 80.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 256 | 10 | quiet | 530.0 | 0 |
| first_index |  |  |  |  |  |  |  |  |  | 256 | 10 | busy | 315.0 | 0 |

- 3 x 3 grid, 30 vehicles reporting every 5 s, 1800 simulated seconds; Delta 30 s, A 30 s.
- Freshness is measured per vehicle (its newest visible record), since across a whole fleet some vehicle has always just reported. With RSU reads a vehicle's newest record is visible as soon as an RSU holds it; without them it waits for the next flush (T).

## E7_location: Location query cost vs r, against direct_ingest filtered to S

| mode | window | r_m | mean_rsus_in_s | mean_regions | mean_indexes_searched | mean_searches | mean_entries_returned | mean_payloads_fetched | mean_rows_returned | mean_true_results | all_correct | median_ms | p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| location | past | 100 | 1.9 | 1.9 | 2.5 | 2.5 | 63.1 | 55.8 | 36.9 | 36.9 | True | 2.585 | 9.293 |
| direct_ingest | past | 100 | 1.9 | 1.9 | 3.1 | 3.1 | 1437.2 | 1437.2 | 36.9 | 36.9 | True | 11.005 | 201.414 |
| location | present | 100 | 1.9 | 1.9 | 2.5 | 2.5 | 63.1 | 55.8 | 37.1 | 37.1 | True | 2.681 | 9.434 |
| direct_ingest | present | 100 | 1.9 | 1.9 | 3.1 | 3.1 | 1437.2 | 1437.2 | 37.1 | 37.1 | True | 10.016 | 241.034 |
| location | past | 250 | 3.6 | 3.6 | 6.0 | 6.0 | 171.1 | 149.7 | 97.7 | 97.7 | True | 3.377 | 33.881 |
| direct_ingest | past | 250 | 3.6 | 3.6 | 3.1 | 3.1 | 1437.2 | 1437.2 | 97.7 | 97.7 | True | 11.932 | 199.685 |
| location | present | 250 | 3.6 | 3.6 | 6.0 | 6.0 | 171.1 | 149.7 | 98.7 | 98.7 | True | 3.654 | 33.233 |
| direct_ingest | present | 250 | 3.6 | 3.6 | 3.1 | 3.1 | 1437.2 | 1437.2 | 98.7 | 98.7 | True | 10.82 | 200.681 |
| location | past | 500 | 6.8 | 6.8 | 10.2 | 10.2 | 281.2 | 249.1 | 155.3 | 155.3 | True | 4.824 | 55.504 |
| direct_ingest | past | 500 | 6.8 | 6.8 | 3.1 | 3.1 | 1437.2 | 1437.2 | 155.3 | 155.3 | True | 10.694 | 342.754 |
| location | present | 500 | 6.8 | 6.8 | 10.2 | 10.2 | 281.2 | 249.1 | 157.7 | 157.7 | True | 5.883 | 58.125 |
| direct_ingest | present | 500 | 6.8 | 6.8 | 3.1 | 3.1 | 1437.2 | 1437.2 | 157.7 | 157.7 | True | 11.165 | 241.377 |
| location | past | 1000 | 14.9 | 14.9 | 19.1 | 19.1 | 622.9 | 551.0 | 330.4 | 330.4 | True | 9.879 | 134.248 |
| direct_ingest | past | 1000 | 14.9 | 14.9 | 3.1 | 3.1 | 1437.2 | 1437.2 | 330.4 | 330.4 | True | 12.413 | 205.308 |
| location | present | 1000 | 14.9 | 14.9 | 19.1 | 19.1 | 622.9 | 551.0 | 335.6 | 335.6 | True | 9.256 | 124.851 |
| direct_ingest | present | 1000 | 14.9 | 14.9 | 3.1 | 3.1 | 1437.2 | 1437.2 | 335.6 | 335.6 | True | 12.434 | 333.442 |
| location | past | 1500 | 23.1 | 23.1 | 30.8 | 30.8 | 1024.4 | 918.5 | 554.0 | 554.0 | True | 13.436 | 228.763 |
| direct_ingest | past | 1500 | 23.1 | 23.1 | 3.1 | 3.1 | 1437.2 | 1437.2 | 554.0 | 554.0 | True | 11.855 | 205.271 |
| location | present | 1500 | 23.1 | 23.1 | 30.8 | 30.8 | 1024.4 | 918.5 | 562.9 | 562.9 | True | 18.278 | 198.822 |
| direct_ingest | present | 1500 | 23.1 | 23.1 | 3.1 | 3.1 | 1437.2 | 1437.2 | 562.9 | 562.9 | True | 12.61 | 205.299 |
| location | past | 2000 | 30.7 | 30.7 | 43.8 | 43.8 | 1661.8 | 1447.5 | 871.3 | 871.3 | True | 18.163 | 335.005 |
| direct_ingest | past | 2000 | 30.7 | 30.7 | 3.1 | 3.1 | 1437.2 | 1437.2 | 871.3 | 871.3 | True | 10.946 | 339.583 |
| location | present | 2000 | 30.7 | 30.7 | 43.8 | 43.8 | 1661.8 | 1447.5 | 885.7 | 885.7 | True | 19.162 | 365.186 |
| direct_ingest | present | 2000 | 30.7 | 30.7 | 3.1 | 3.1 | 1437.2 | 1437.2 | 885.7 | 885.7 | True | 10.692 | 209.051 |

- 6 x 6 grid (500 m spacing, 300 m coverage), 60 vehicles, 1800 simulated seconds, then everything built and merged; 20 random points and speed ranges, the same at every radius and for both modes.
- Both modes answer the same question: records whose RSU is in S. The baseline fetches and decrypts every record in the speed range, then drops those outside S; the location query searches only the regions of S. Per-point rows are in the CSV (scope = point).

## E8_ingest: Ingest throughput vs build workers; envelope cost

| part | path | timed | build_workers | records | indexes | ingest_s | build_s | merge_s | records_per_s | us_per_record | op | median_us | p95_us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| throughput | phase2 | separate | 1 | 32768 | 32 | 8.85 | 10.66 |  | 1679.1 | 595.6 |  |  |  |
| throughput | phase2 | separate | 2 | 32768 | 32 | 8.96 | 11.7 |  | 1586.1 | 630.5 |  |  |  |
| throughput | phase2 | separate | 4 | 32768 | 32 | 9.96 | 11.87 |  | 1500.5 | 666.4 |  |  |  |
| throughput | phase2 | separate | 8 | 32768 | 32 | 9.96 | 11.98 |  | 1493.6 | 669.5 |  |  |  |
| throughput | phase1 | separate | 1 | 32768 | 1 | 3.67 | 18.02 |  | 1510.8 | 661.9 |  |  |  |
| throughput | phase2 | e2_ingest_total | 1 | 32768 | 16 | 9.77 | 13.49 | 10.84 | 961.1 | 1040.4 |  |  |  |
| throughput | phase1 | e2_ingest_total | 1 | 32768 | 2 | 0.98 | 13.43 | 16.11 | 1073.9 | 931.2 |  |  |  |
| envelope |  |  |  |  |  |  |  |  |  |  | seal | 113.1 | 123.0 |
| envelope |  |  |  |  |  |  |  |  |  |  | open_and_verify | 154.1 | 166.6 |
| envelope |  |  |  |  |  |  |  |  |  |  | hpke_open | 47.1 | 52.8 |
| envelope |  |  |  |  |  |  |  |  |  |  | ed25519_verify | 97.6 | 104.8 |
| envelope |  |  |  |  |  |  |  |  |  |  | record_hash | 3.0 | 3.7 |

- 32768 records over 8 regions (8 vehicles each); PCS state and cloud on SQLite on the work directory. Envelopes are sealed and Phase 1 records made before timing starts; sealing is not timed.
- timed = separate: ingest_s: every record ingested, nothing built in between; then build_s: every staged record built into indexes; merges not run, not timed. One run per row. phase2: b_max = 1024; flush handling never builds. phase1: b_max = records + 1, because insert_many builds as soon as staging reaches b_max (P1 7.1 step 6), which would put build time inside ingest_s; the build then makes one index of every record.
- timed = e2_ingest_total: E2 ingest_total: a stream of batches; per batch, ingest, build everything staged, then consolidate (merges cascade); all three timed and summed; median over repeats. Batches of 4096 records (16 flushes of 256, round robin over the RSUs, for phase2); s = 4 and b_max = 2^20 as in E2, so no build happens inside ingest; build_workers = 1; the row is the run with the median total of 5 after 1 warm-up. Same definition as E2's ingest_total, so the two paths and E2 compare directly.
- Build workers run in threads; the scheme's AES, HMAC and HKDF calls are short, so the Python interpreter lock limits how much parallel builds can gain.
- Payload header 32 bytes; envelope 1232 bytes.
