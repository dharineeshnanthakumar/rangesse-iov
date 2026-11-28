# Evaluation results

Profile `full`, 5 timed repeats after 1 warm-up per timed point; median and p95. Wall-clock run time 149.2 min.
Python 3.13.13, 11th Gen Intel(R) Core(TM) i5-11320H @ 3.20GHz (8 logical CPUs), SQLite 3.47.2, databases on btrfs. Git commit: 32c72f42bbc32caa98ee810fe40364763b83de8c.
Each experiment's CSV and JSON metadata (configs, seeds, workloads) are alongside.

**Network.** HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.

## Run notes

Full profile, run on a laptop from 21:38:47 on 27 November to 00:07:59 on 28 November 2026 (IST):
149.2 min wall clock (`/usr/bin/time`: 2:29:11 elapsed, 91% CPU, peak RSS 3.7 GB), exit 0.
The run was wrapped in `systemd-inhibit --what=sleep:idle`. The system journal has no suspend
between 21:30 and 00:15; on 19–20 November it logged all three suspends of the earlier run.
So no part of this run was asleep. The report (`python -m rangesse.eval.report`) ran right after,
at 00:08. Source: `results/bench_logs/` (`bench.started`, `bench_full.log`, `report.log`).

| Experiment | Started | Wall clock | Asleep | Active |
| --- | --- | --- | --- | --- |
| E1 | 21:38:48 | 4.8 min | 0 | 4.8 min |
| E2 | 21:43:38 | 48.6 min | 0 | 48.6 min |
| E3 | 22:32:15 | 31.0 min | 0 | 31.0 min |
| E4 | 23:03:17 | 7.5 min | 0 | 7.5 min |
| E5 | 23:10:46 | 32.8 min | 0 | 32.8 min |
| E6 | 23:43:32 | 11.4 min | 0 | 11.4 min |
| E7 | 23:54:54 | 3.6 min | 0 | 3.6 min |
| E8 | 23:58:28 | 9.5 min | 0 | 9.5 min |

- Start times and wall-clock durations come from each experiment's JSON (`started`, `duration_s`).
  They add up to the run's 149.2 min.
- Timed samples use Python's `perf_counter`, a monotonic clock. With no suspend in this run, the
  `duration_s` wall-clock field and the timed samples measure the same elapsed time.
- In E2, three of the 13 points have a p95/median spread above 1.06: the top-level merge at
  n = 65536 (1.37), the merge at n = 32768 (1.17) and the build at n = 1024 (1.10). Nothing was
  suspended, so sleep is not the cause; the cause was not investigated.
- E3's p95 is 2–5 times its median in every row (median ratio 2.9). That comes from the queries
  themselves: ranges of the same width return very different numbers of records, depending on
  where they fall in the data.
- Databases were on btrfs on an NVMe disk (results/tmp), so SQLite's fsync had its real cost.
- This run replaces the 19–20 November run, whose E2 and E3 overlapped three suspends (8 h 26 min
  asleep). Those results are in git history (commit `d6349a3`).

## E1_storage: Storage per tuple vs n

| n | i2_bytes_per_tuple | index_to_payload_local | index_to_payload_remote | directory_bytes_per_record | directory_with_indexes_bytes_per_record |
| --- | --- | --- | --- | --- | --- |
| 1024 | 1121.1 | 1.05 | 1.153 | 108.0 | 308.0 |
| 2048 | 1239.1 | 1.16 | 1.212 | 116.0 | 298.0 |
| 4096 | 1357.0 | 1.271 | 1.297 | 111.0 | 291.0 |
| 8192 | 1475.0 | 1.381 | 1.394 | 113.5 | 291.5 |
| 16384 | 1593.0 | 1.492 | 1.498 | 113.2 | 292.0 |
| 32768 | 1711.0 | 1.602 | 1.605 | 111.4 | 289.5 |
| 65536 | 1829.0 | 1.713 | 1.714 | 112.1 | 289.7 |
| 131072 | 1947.0 | 1.823 | 1.824 | 111.8 | 289.6 |
| 262144 | 2065.0 | 1.934 | 1.934 | 112.0 | 289.4 |
| 524288 | 2183.0 | 2.044 | 2.044 | 112.0 | 289.6 |
| 1048576 | 2301.0 | 2.154 | 2.155 | 111.8 | 289.2 |

- Entry counts are exact: entries have a fixed size and their number depends only on n and x (I2) or on the distinct values (I1). Counts were checked against real builds for n in [1024, 2048, 4096, 8192, 16384].
- Storage is deterministic, so E1 has no repeats.

## E2_build: Build time, merge time per level, amortised ingest

| part | n | level | median_ms | p95_ms | median_us_per_tuple |
| --- | --- | --- | --- | --- | --- |
| build | 256 |  | 85.388 | 89.237 | 333.55 |
| build | 512 |  | 148.05 | 152.061 | 289.16 |
| build | 1024 |  | 322.247 | 353.881 | 314.69 |
| build | 2048 |  | 804.18 | 833.069 | 392.67 |
| build | 4096 |  | 1976.247 | 2003.507 | 482.48 |
| build | 8192 |  | 4402.34 | 4489.954 | 537.4 |
| build | 16384 |  | 10014.373 | 10584.083 | 611.23 |
| build | 32768 |  | 21857.529 | 22580.457 | 667.04 |
| build | 65536 |  | 86573.65 | 91413.391 | 1321.01 |
| merge | 8192 | 0 | 4339.323 | 4556.587 | 529.7 |
| merge | 16384 | 1 | 9886.348 | 10184.831 | 603.41 |
| merge | 32768 | 2 | 22412.578 | 26191.689 | 683.98 |
| merge | 65536 | 3 | 68349.639 | 93655.858 | 1042.93 |
| ingest_insert | 65536 |  |  |  | 41.42 |
| ingest_build | 65536 |  |  |  | 515.18 |
| ingest_merge | 65536 |  |  |  | 1380.4 |
| ingest_total | 65536 |  |  |  | 1938.31 |

- Merges: 16 batches of 4096 records, s = 2, cascading to the top level.
- Ingest: 16 batches of 4096 records, each inserted, built and consolidated (s = 4), as the scheduler would.
- Backend: CS in-process on SQLite, PCS state in SQLite (synchronous = FULL).

## E3_query: Query latency vs R, n and active indexes

| sweep | backend | i1_mode | route | n | R | k | total_median_ms | total_p95_ms | crypto_median_ms | cs_median_ms | transfer_median_ms | searches_per_query | mean_true_results | median_us_per_result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R | sqlite | local | all | 65536 | 1 | 1 | 22.948 | 113.808 | 4.593 | 13.253 | 0.0 | 0.65 | 347.35 | 89.5 |
| R | sqlite | local | all | 65536 | 5 | 1 | 133.555 | 675.203 | 26.234 | 79.796 | 0.0 | 0.7 | 1714.8 | 87.0 |
| R | sqlite | local | all | 65536 | 10 | 1 | 276.947 | 829.059 | 56.292 | 160.217 | 0.0 | 0.7 | 3492.45 | 80.0 |
| R | sqlite | local | all | 65536 | 20 | 1 | 397.574 | 1553.518 | 85.591 | 212.472 | 0.0 | 0.7 | 6670.05 | 83.3 |
| R | sqlite | local | all | 65536 | 50 | 1 | 788.342 | 2854.587 | 166.746 | 426.585 | 0.0 | 0.9 | 14186.05 | 80.7 |
| n | sqlite | local | all | 1024 | 10 | 1 | 2.686 | 9.452 | 0.719 | 1.199 | 0.0 | 0.65 | 53.25 | 63.3 |
| n | sqlite | local | all | 4096 | 10 | 1 | 14.986 | 41.369 | 3.534 | 7.719 | 0.0 | 0.65 | 215.7 | 67.3 |
| n | sqlite | local | all | 16384 | 10 | 1 | 62.109 | 179.093 | 13.613 | 34.169 | 0.0 | 0.7 | 865.1 | 73.6 |
| n | sqlite | local | all | 65536 | 10 | 1 | 276.947 | 829.059 | 56.292 | 160.217 | 0.0 | 0.7 | 3492.45 | 80.0 |
| k | sqlite | local | all | 16384 | 10 | 1 | 62.161 | 182.789 | 13.533 | 34.36 | 0.0 | 0.7 | 865.1 | 73.5 |
| k | sqlite | local | scoped | 16384 | 10 | 1 | 61.534 | 198.367 | 13.446 | 33.981 | 0.0 | 0.7 | 865.1 | 73.7 |
| k | sqlite | local | all | 16384 | 10 | 2 | 59.584 | 160.481 | 11.212 | 50.439 | 0.0 | 1.4 | 431.85 | 135.6 |
| k | sqlite | local | scoped | 16384 | 10 | 2 | 30.755 | 92.277 | 6.666 | 17.1 | 0.0 | 0.7 | 431.85 | 74.3 |
| k | sqlite | local | all | 16384 | 10 | 4 | 57.244 | 153.66 | 9.729 | 73.491 | 0.0 | 2.7 | 217.1 | 258.9 |
| k | sqlite | local | scoped | 16384 | 10 | 4 | 15.263 | 50.181 | 3.287 | 8.428 | 0.0 | 0.7 | 217.1 | 75.3 |
| k | sqlite | local | all | 16384 | 10 | 8 | 61.931 | 151.434 | 9.645 | 135.538 | 0.0 | 5.35 | 107.6 | 548.5 |
| k | sqlite | local | scoped | 16384 | 10 | 8 | 9.699 | 23.755 | 1.999 | 5.561 | 0.0 | 0.7 | 107.6 | 79.7 |
| k | sqlite | local | all | 16384 | 10 | 16 | 57.833 | 180.427 | 8.45 | 179.148 | 0.0 | 10.55 | 54.2 | 1087.8 |
| k | sqlite | local | scoped | 16384 | 10 | 16 | 4.587 | 14.825 | 0.967 | 2.46 | 0.0 | 0.7 | 54.2 | 94.0 |
| R | sqlite | remote | all | 65536 | 1 | 1 | 22.984 | 113.505 | 4.627 | 13.401 | 0.0 | 2.0 | 347.35 | 88.7 |
| R | sqlite | remote | all | 65536 | 5 | 1 | 131.655 | 668.077 | 25.838 | 78.824 | 0.0 | 2.0 | 1714.8 | 85.5 |
| R | sqlite | remote | all | 65536 | 10 | 1 | 278.249 | 880.812 | 57.589 | 169.754 | 0.0 | 2.0 | 3492.45 | 82.3 |
| R | sqlite | remote | all | 65536 | 20 | 1 | 395.925 | 1547.385 | 86.418 | 213.016 | 0.0 | 2.0 | 6670.05 | 84.5 |
| R | sqlite | remote | all | 65536 | 50 | 1 | 785.936 | 2876.964 | 170.79 | 426.667 | 0.0 | 2.0 | 14186.05 | 81.3 |
| n | sqlite | remote | all | 1024 | 10 | 1 | 2.966 | 9.55 | 0.793 | 1.335 | 0.0 | 2.0 | 53.25 | 66.2 |
| n | sqlite | remote | all | 4096 | 10 | 1 | 15.328 | 45.485 | 3.441 | 8.347 | 0.0 | 2.0 | 215.7 | 70.9 |
| n | sqlite | remote | all | 16384 | 10 | 1 | 62.989 | 182.561 | 13.744 | 35.198 | 0.0 | 2.0 | 865.1 | 74.9 |
| n | sqlite | remote | all | 65536 | 10 | 1 | 278.249 | 880.812 | 57.589 | 169.754 | 0.0 | 2.0 | 3492.45 | 82.3 |
| k | sqlite | remote | all | 16384 | 10 | 1 | 64.806 | 210.007 | 14.278 | 35.89 | 0.0 | 2.0 | 865.1 | 80.1 |
| k | sqlite | remote | scoped | 16384 | 10 | 1 | 66.559 | 209.625 | 14.231 | 37.541 | 0.0 | 2.0 | 865.1 | 79.2 |
| k | sqlite | remote | all | 16384 | 10 | 2 | 57.864 | 163.05 | 10.794 | 48.883 | 0.0 | 4.0 | 431.85 | 136.5 |
| k | sqlite | remote | scoped | 16384 | 10 | 2 | 31.165 | 92.181 | 6.761 | 17.371 | 0.0 | 2.0 | 431.85 | 75.1 |
| k | sqlite | remote | all | 16384 | 10 | 4 | 58.785 | 153.986 | 10.078 | 78.965 | 0.0 | 8.0 | 217.1 | 274.1 |
| k | sqlite | remote | scoped | 16384 | 10 | 4 | 15.713 | 46.075 | 3.369 | 8.74 | 0.0 | 2.0 | 217.1 | 77.8 |
| k | sqlite | remote | all | 16384 | 10 | 8 | 62.715 | 152.511 | 10.342 | 154.546 | 0.0 | 16.0 | 107.6 | 602.5 |
| k | sqlite | remote | scoped | 16384 | 10 | 8 | 10.256 | 25.1 | 2.139 | 5.876 | 0.0 | 2.0 | 107.6 | 85.7 |
| k | sqlite | remote | all | 16384 | 10 | 16 | 68.156 | 198.958 | 10.811 | 226.229 | 0.0 | 32.0 | 54.2 | 1213.3 |
| k | sqlite | remote | scoped | 16384 | 10 | 16 | 4.792 | 14.078 | 1.044 | 2.626 | 0.0 | 2.0 | 54.2 | 97.4 |
| R | http | local | all | 65536 | 1 | 1 | 31.974 | 149.318 | 4.579 | 13.67 | 8.688 | 0.65 | 347.35 | 124.1 |
| R | http | local | all | 65536 | 5 | 1 | 180.029 | 845.927 | 25.95 | 78.762 | 43.289 | 0.7 | 1714.8 | 109.9 |
| R | http | local | all | 65536 | 10 | 1 | 348.119 | 997.886 | 56.866 | 160.449 | 67.716 | 0.7 | 3492.45 | 102.0 |
| R | http | local | all | 65536 | 20 | 1 | 483.324 | 1908.583 | 88.627 | 209.735 | 87.729 | 0.7 | 6670.05 | 109.4 |
| R | http | local | all | 65536 | 50 | 1 | 958.232 | 3698.332 | 176.925 | 428.592 | 177.859 | 0.9 | 14186.05 | 104.3 |
| n | http | local | all | 1024 | 10 | 1 | 6.309 | 15.65 | 0.759 | 1.357 | 3.39 | 0.65 | 53.25 | 124.0 |
| n | http | local | all | 4096 | 10 | 1 | 22.899 | 61.154 | 3.692 | 7.943 | 7.285 | 0.65 | 215.7 | 108.2 |
| n | http | local | all | 16384 | 10 | 1 | 82.606 | 234.51 | 13.975 | 35.114 | 19.079 | 0.7 | 865.1 | 97.3 |
| n | http | local | all | 65536 | 10 | 1 | 348.119 | 997.886 | 56.866 | 160.449 | 67.716 | 0.7 | 3492.45 | 102.0 |
| k | http | local | all | 16384 | 10 | 1 | 81.437 | 225.357 | 13.48 | 34.639 | 18.916 | 0.7 | 865.1 | 97.4 |
| k | http | local | scoped | 16384 | 10 | 1 | 81.108 | 227.399 | 13.402 | 34.598 | 19.278 | 0.7 | 865.1 | 97.9 |
| k | http | local | all | 16384 | 10 | 2 | 80.092 | 224.824 | 10.609 | 50.52 | 22.644 | 1.4 | 431.85 | 191.6 |
| k | http | local | scoped | 16384 | 10 | 2 | 44.418 | 119.035 | 6.915 | 18.978 | 11.415 | 0.7 | 431.85 | 101.5 |
| k | http | local | all | 16384 | 10 | 4 | 77.424 | 216.512 | 9.068 | 80.954 | 30.637 | 2.7 | 217.1 | 383.1 |
| k | http | local | scoped | 16384 | 10 | 4 | 23.358 | 64.539 | 3.466 | 8.925 | 7.32 | 0.7 | 217.1 | 112.5 |
| k | http | local | all | 16384 | 10 | 8 | 99.773 | 252.518 | 10.635 | 182.18 | 58.822 | 5.35 | 107.6 | 895.2 |
| k | http | local | scoped | 16384 | 10 | 8 | 15.856 | 35.66 | 2.055 | 5.918 | 5.681 | 0.7 | 107.6 | 137.6 |
| k | http | local | all | 16384 | 10 | 16 | 103.475 | 322.234 | 9.86 | 324.693 | 71.322 | 10.55 | 54.2 | 2155.5 |
| k | http | local | scoped | 16384 | 10 | 16 | 9.429 | 25.983 | 0.958 | 2.623 | 4.6 | 0.7 | 54.2 | 187.2 |
| R | http | remote | all | 65536 | 1 | 1 | 34.21 | 122.561 | 4.707 | 13.844 | 10.265 | 2.0 | 347.35 | 130.5 |
| R | http | remote | all | 65536 | 5 | 1 | 170.692 | 858.51 | 25.899 | 82.265 | 35.76 | 2.0 | 1714.8 | 112.2 |
| R | http | remote | all | 65536 | 10 | 1 | 341.471 | 979.576 | 55.136 | 159.085 | 66.613 | 2.0 | 3492.45 | 102.1 |
| R | http | remote | all | 65536 | 20 | 1 | 493.348 | 1966.069 | 91.172 | 217.485 | 90.688 | 2.0 | 6670.05 | 113.0 |
| R | http | remote | all | 65536 | 50 | 1 | 976.752 | 3743.959 | 178.164 | 432.61 | 186.041 | 2.0 | 14186.05 | 106.4 |
| n | http | remote | all | 1024 | 10 | 1 | 8.692 | 24.762 | 0.862 | 1.533 | 5.575 | 2.0 | 53.25 | 172.7 |
| n | http | remote | all | 4096 | 10 | 1 | 23.838 | 62.264 | 3.467 | 8.202 | 8.392 | 2.0 | 215.7 | 111.9 |
| n | http | remote | all | 16384 | 10 | 1 | 82.299 | 235.118 | 13.537 | 34.612 | 20.179 | 2.0 | 865.1 | 99.4 |
| n | http | remote | all | 65536 | 10 | 1 | 341.471 | 979.576 | 55.136 | 159.085 | 66.613 | 2.0 | 3492.45 | 102.1 |
| k | http | remote | all | 16384 | 10 | 1 | 82.622 | 235.003 | 13.444 | 34.361 | 20.429 | 2.0 | 865.1 | 100.9 |
| k | http | remote | scoped | 16384 | 10 | 1 | 82.918 | 237.947 | 13.491 | 34.679 | 20.587 | 2.0 | 865.1 | 99.9 |
| k | http | remote | all | 16384 | 10 | 2 | 92.822 | 244.368 | 12.729 | 60.947 | 28.105 | 4.0 | 431.85 | 214.3 |
| k | http | remote | scoped | 16384 | 10 | 2 | 46.979 | 164.272 | 7.183 | 18.849 | 13.328 | 2.0 | 431.85 | 111.4 |
| k | http | remote | all | 16384 | 10 | 4 | 89.254 | 218.323 | 10.884 | 111.865 | 40.417 | 8.0 | 217.1 | 443.9 |
| k | http | remote | scoped | 16384 | 10 | 4 | 26.985 | 61.305 | 3.771 | 10.593 | 8.689 | 2.0 | 217.1 | 123.0 |
| k | http | remote | all | 16384 | 10 | 8 | 116.129 | 256.732 | 11.569 | 298.034 | 101.584 | 16.0 | 107.6 | 1036.4 |
| k | http | remote | scoped | 16384 | 10 | 8 | 17.991 | 39.167 | 2.19 | 6.261 | 7.08 | 2.0 | 107.6 | 160.2 |
| k | http | remote | all | 16384 | 10 | 16 | 135.269 | 296.232 | 11.463 | 528.758 | 141.222 | 32.0 | 54.2 | 2635.1 |
| k | http | remote | scoped | 16384 | 10 | 16 | 9.751 | 27.408 | 1.008 | 2.845 | 5.245 | 2.0 | 54.2 | 173.4 |

- HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.
- With k > 1 indexes the PCS queries them in parallel threads, so the parts are summed over threads and can add up to more than the total; 'other' can then be negative.
- p95 is often several times the median: queries of the same width return very different numbers of records, depending on where the range falls in the data.
- Each point: warm-up queries, then the workload repeated 5 times; median and p95 over all timed queries.
- The local vs remote I1 and route all vs scoped trade-offs of section 12 are the i1_mode and route columns here.
- Configurations (backend x I1 mode x n or k, and the routes and R values within one) ran in a random order (seed 2029, column run_order); rows are listed in a fixed order. Each R and each k has one query sample, shared by both backends, both I1 modes and both routes (column query_sample).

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
| delta | 10 |  | 360 | 6 | 5.0 | 287.778 | 1005.311 | 164.781 |  |  |  |
| delta | 30 |  | 120 | 6 | 15.0 | 331.947 | 737.159 | 108.366 |  |  |  |
| delta | 60 |  | 60 | 6 | 29.8 | 319.776 | 727.521 | 81.626 |  |  |  |
| delta | 120 |  | 30 | 6 | 59.8 | 336.12 | 730.814 | 73.006 |  |  |  |
| delta | 300 |  | 12 | 3 | 149.5 | 329.316 | 771.093 | 51.7 |  |  |  |
| rekey |  | False |  |  |  | 61312.08 | 68599.005 |  | 1871.1 | 4425.1 | 4779.0 |
| rekey |  | True |  |  |  | 87070.216 | 88642.886 |  | 2657.2 | 7581.1 | 7935.0 |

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
| location | past | 100 | 1.9 | 1.9 | 2.5 | 2.5 | 63.1 | 55.7 | 36.9 | 36.9 | True | 2.918 | 10.672 |
| direct_ingest | past | 100 | 1.9 | 1.9 | 3.1 | 3.1 | 1439.0 | 1439.0 | 36.9 | 36.9 | True | 12.24 | 235.241 |
| location | present | 100 | 1.9 | 1.9 | 2.5 | 2.5 | 63.1 | 55.7 | 37.1 | 37.1 | True | 2.936 | 14.053 |
| direct_ingest | present | 100 | 1.9 | 1.9 | 3.1 | 3.1 | 1439.0 | 1439.0 | 37.1 | 37.1 | True | 11.643 | 376.531 |
| location | past | 250 | 3.6 | 3.6 | 6.0 | 6.0 | 171.1 | 150.2 | 97.7 | 97.7 | True | 4.033 | 38.371 |
| direct_ingest | past | 250 | 3.6 | 3.6 | 3.1 | 3.1 | 1439.0 | 1439.0 | 97.7 | 97.7 | True | 14.193 | 237.186 |
| location | present | 250 | 3.6 | 3.6 | 6.0 | 6.0 | 171.1 | 150.2 | 98.7 | 98.7 | True | 4.472 | 39.164 |
| direct_ingest | present | 250 | 3.6 | 3.6 | 3.1 | 3.1 | 1439.0 | 1439.0 | 98.7 | 98.7 | True | 12.302 | 382.759 |
| location | past | 500 | 6.8 | 6.8 | 10.2 | 10.2 | 281.2 | 248.6 | 155.3 | 155.3 | True | 5.691 | 64.409 |
| direct_ingest | past | 500 | 6.8 | 6.8 | 3.1 | 3.1 | 1439.0 | 1439.0 | 155.3 | 155.3 | True | 11.813 | 236.565 |
| location | present | 500 | 6.8 | 6.8 | 10.2 | 10.2 | 281.2 | 248.6 | 157.7 | 157.7 | True | 6.683 | 65.191 |
| direct_ingest | present | 500 | 6.8 | 6.8 | 3.1 | 3.1 | 1439.0 | 1439.0 | 157.7 | 157.7 | True | 12.57 | 385.426 |
| location | past | 1000 | 14.9 | 14.9 | 19.1 | 19.1 | 622.9 | 549.9 | 330.4 | 330.4 | True | 11.037 | 148.51 |
| direct_ingest | past | 1000 | 14.9 | 14.9 | 3.1 | 3.1 | 1439.0 | 1439.0 | 330.4 | 330.4 | True | 11.924 | 381.056 |
| location | present | 1000 | 14.9 | 14.9 | 19.1 | 19.1 | 622.9 | 549.9 | 335.6 | 335.6 | True | 11.247 | 156.395 |
| direct_ingest | present | 1000 | 14.9 | 14.9 | 3.1 | 3.1 | 1439.0 | 1439.0 | 335.6 | 335.6 | True | 12.79 | 371.772 |
| location | past | 1500 | 23.1 | 23.1 | 30.8 | 30.8 | 1024.4 | 917.0 | 554.0 | 554.0 | True | 18.357 | 262.261 |
| direct_ingest | past | 1500 | 23.1 | 23.1 | 3.1 | 3.1 | 1439.0 | 1439.0 | 554.0 | 554.0 | True | 11.354 | 387.924 |
| location | present | 1500 | 23.1 | 23.1 | 30.8 | 30.8 | 1024.4 | 917.0 | 562.9 | 562.9 | True | 19.517 | 209.781 |
| direct_ingest | present | 1500 | 23.1 | 23.1 | 3.1 | 3.1 | 1439.0 | 1439.0 | 562.9 | 562.9 | True | 13.383 | 243.106 |
| location | past | 2000 | 30.7 | 30.7 | 43.8 | 43.8 | 1661.8 | 1448.3 | 871.3 | 871.3 | True | 20.472 | 372.854 |
| direct_ingest | past | 2000 | 30.7 | 30.7 | 3.1 | 3.1 | 1439.0 | 1439.0 | 871.3 | 871.3 | True | 12.398 | 238.674 |
| location | present | 2000 | 30.7 | 30.7 | 43.8 | 43.8 | 1661.8 | 1448.3 | 885.7 | 885.7 | True | 22.226 | 443.393 |
| direct_ingest | present | 2000 | 30.7 | 30.7 | 3.1 | 3.1 | 1439.0 | 1439.0 | 885.7 | 885.7 | True | 13.251 | 241.967 |

- 6 x 6 grid (500 m spacing, 300 m coverage), 60 vehicles, 1800 simulated seconds, then everything built and merged; 20 random points and speed ranges, the same at every radius and for both modes.
- Both modes answer the same question: records whose RSU is in S. The baseline fetches and decrypts every record in the speed range, then drops those outside S; the location query searches only the regions of S. Per-point rows are in the CSV (scope = point).

## E8_ingest: Ingest throughput vs build workers; envelope cost

| part | path | timed | build_workers | records | indexes | ingest_s | build_s | merge_s | records_per_s | us_per_record | op | median_us | p95_us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| throughput | phase2 | separate | 1 | 32768 | 32 | 11.17 | 13.65 |  | 1320.4 | 757.3 |  |  |  |
| throughput | phase2 | separate | 2 | 32768 | 32 | 11.28 | 12.86 |  | 1357.3 | 736.8 |  |  |  |
| throughput | phase2 | separate | 4 | 32768 | 32 | 11.32 | 14.11 |  | 1288.7 | 776.0 |  |  |  |
| throughput | phase2 | separate | 8 | 32768 | 32 | 11.2 | 13.03 |  | 1352.7 | 739.2 |  |  |  |
| throughput | phase1 | separate | 1 | 32768 | 1 | 2.35 | 21.35 |  | 1382.2 | 723.5 |  |  |  |
| throughput | phase2 | e2_ingest_total | 1 | 32768 | 16 | 11.37 | 14.24 | 12.57 | 858.0 | 1165.5 |  |  |  |
| throughput | phase1 | e2_ingest_total | 1 | 32768 | 2 | 1.09 | 15.43 | 18.81 | 927.4 | 1078.3 |  |  |  |
| envelope |  |  |  |  |  |  |  |  |  |  | seal | 122.6 | 127.1 |
| envelope |  |  |  |  |  |  |  |  |  |  | open_and_verify | 166.4 | 176.6 |
| envelope |  |  |  |  |  |  |  |  |  |  | hpke_open | 51.1 | 55.0 |
| envelope |  |  |  |  |  |  |  |  |  |  | ed25519_verify | 105.0 | 111.6 |
| envelope |  |  |  |  |  |  |  |  |  |  | record_hash | 3.5 | 4.0 |

- 32768 records over 8 regions (8 vehicles each); PCS state and cloud on SQLite on the work directory. Envelopes are sealed and Phase 1 records made before timing starts; sealing is not timed.
- timed = separate: ingest_s: every record ingested, nothing built in between; then build_s: every staged record built into indexes; merges not run, not timed. One run per row. phase2: b_max = 1024; flush handling never builds. phase1: b_max = records + 1, because insert_many builds as soon as staging reaches b_max (P1 7.1 step 6), which would put build time inside ingest_s; the build then makes one index of every record.
- timed = e2_ingest_total: E2 ingest_total: a stream of batches; per batch, ingest, build everything staged, then consolidate (merges cascade); all three timed and summed; median over repeats. Batches of 4096 records (16 flushes of 256, round robin over the RSUs, for phase2); s = 4 and b_max = 2^20 as in E2, so no build happens inside ingest; build_workers = 1; the row is the run with the median total of 5 after 1 warm-up. Same definition as E2's ingest_total, so the two paths and E2 compare directly.
- Build workers are processes (forkserver); each builds one index's encrypted dictionaries from its chunk and derived keys. The main process chooses chunks, seals and uploads payloads, uploads dictionaries and commits, one region after another, so only the dictionary part runs in parallel; the first build_all with workers > 1 also starts the pool.
- Payload header 32 bytes; envelope 1232 bytes.
