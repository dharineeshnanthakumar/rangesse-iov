# Evaluation results

Profile `quick`, 5 timed repeats after 1 warm-up per timed point; median and p95. Wall-clock run time 2.7 min.
Python 3.13.13, 11th Gen Intel(R) Core(TM) i5-11320H @ 3.20GHz (8 logical CPUs), SQLite 3.47.2, databases on btrfs. Git commit: 76b7a0502b8bb4d3549828fbacaad52a2b56a40c.
Each experiment's CSV and JSON metadata (configs, seeds, workloads) are alongside.

**Network.** HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.

## E1_storage: Storage per tuple vs n

| n | i2_bytes_per_tuple | index_to_payload_local | index_to_payload_remote | directory_bytes_per_record | directory_with_indexes_bytes_per_record |
| --- | --- | --- | --- | --- | --- |
| 1024 | 1121.1 | 1.05 | 1.153 | 96.0 | 208.0 |
| 2048 | 1239.1 | 1.16 | 1.212 | 100.0 | 210.0 |
| 4096 | 1357.0 | 1.271 | 1.297 | 101.0 | 205.0 |
| 8192 | 1475.0 | 1.381 | 1.394 | 99.0 | 202.5 |
| 16384 | 1593.0 | 1.492 | 1.498 | 97.2 | 201.0 |
| 32768 | 1711.0 | 1.602 | 1.605 |  |  |
| 65536 | 1829.0 | 1.713 | 1.714 |  |  |
| 131072 | 1947.0 | 1.823 | 1.824 |  |  |
| 262144 | 2065.0 | 1.934 | 1.934 |  |  |
| 524288 | 2183.0 | 2.044 | 2.044 |  |  |
| 1048576 | 2301.0 | 2.154 | 2.155 |  |  |

- Entry counts are exact: entries have a fixed size and their number depends only on n and x (I2) or on the distinct values (I1). Counts were checked against real builds for n in [1024, 2048, 4096].
- Storage is deterministic, so E1 has no repeats.

## E2_build: Build time, merge time per level, amortised ingest

| part | n | level | median_ms | p95_ms | median_us_per_tuple |
| --- | --- | --- | --- | --- | --- |
| build | 256 |  | 98.055 | 99.788 | 383.03 |
| build | 512 |  | 173.469 | 213.101 | 338.81 |
| build | 1024 |  | 382.691 | 397.196 | 373.72 |
| build | 2048 |  | 862.455 | 879.518 | 421.12 |
| merge | 512 | 0 | 166.479 | 205.66 | 325.15 |
| merge | 1024 | 1 | 365.731 | 395.267 | 357.16 |
| merge | 2048 | 2 | 882.369 | 903.252 | 430.84 |
| ingest_insert | 2048 |  |  |  | 40.9 |
| ingest_build | 2048 |  |  |  | 407.67 |
| ingest_merge | 2048 |  |  |  | 390.79 |
| ingest_total | 2048 |  |  |  | 836.09 |

- Merges: 8 batches of 256 records, s = 2, cascading to the top level.
- Ingest: 8 batches of 256 records, each inserted, built and consolidated (s = 4), as the scheduler would.
- Backend: CS in-process on SQLite, PCS state in SQLite (synchronous = FULL).

## E3_query: Query latency vs R, n and active indexes

| sweep | backend | i1_mode | route | n | R | k | total_median_ms | total_p95_ms | crypto_median_ms | cs_median_ms | transfer_median_ms | searches_per_query |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| n | sqlite | local | all | 1024 | 10 | 1 | 4.67 | 10.152 | 1.608 | 2.125 | 0.0 | 0.88 |
| R | sqlite | local | all | 2048 | 1 | 1 | 1.067 | 4.493 | 0.351 | 0.487 | 0.0 | 0.88 |
| R | sqlite | local | all | 2048 | 5 | 1 | 5.159 | 18.943 | 1.694 | 2.472 | 0.0 | 0.88 |
| R | sqlite | local | all | 2048 | 10 | 1 | 10.001 | 21.495 | 3.338 | 4.66 | 0.0 | 0.88 |
| n | sqlite | local | all | 2048 | 10 | 1 | 10.001 | 21.495 | 3.338 | 4.66 | 0.0 | 0.88 |
| R | sqlite | local | all | 2048 | 20 | 1 | 19.595 | 37.943 | 6.33 | 9.268 | 0.0 | 0.88 |
| R | sqlite | local | all | 2048 | 50 | 1 | 40.06 | 77.509 | 13.491 | 18.277 | 0.0 | 1.0 |
| k | sqlite | local | all | 2048 | 10 | 1 | 10.016 | 21.58 | 3.327 | 4.707 | 0.0 | 0.88 |
| k | sqlite | local | scoped | 2048 | 10 | 1 | 10.112 | 21.67 | 3.357 | 4.705 | 0.0 | 0.88 |
| k | sqlite | local | all | 2048 | 10 | 2 | 9.596 | 21.873 | 2.585 | 7.395 | 0.0 | 1.75 |
| k | sqlite | local | scoped | 2048 | 10 | 2 | 5.09 | 10.567 | 1.6 | 2.304 | 0.0 | 0.88 |
| k | sqlite | local | all | 2048 | 10 | 4 | 9.175 | 30.476 | 2.232 | 13.26 | 0.0 | 3.5 |
| k | sqlite | local | scoped | 2048 | 10 | 4 | 2.088 | 8.162 | 0.737 | 0.891 | 0.0 | 0.88 |
| n | sqlite | remote | all | 1024 | 10 | 1 | 5.27 | 10.592 | 1.755 | 2.411 | 0.0 | 2.0 |
| R | sqlite | remote | all | 2048 | 1 | 1 | 1.116 | 4.516 | 0.365 | 0.511 | 0.0 | 2.0 |
| R | sqlite | remote | all | 2048 | 5 | 1 | 5.133 | 18.648 | 1.656 | 2.423 | 0.0 | 2.0 |
| R | sqlite | remote | all | 2048 | 10 | 1 | 10.115 | 21.231 | 3.388 | 4.708 | 0.0 | 2.0 |
| n | sqlite | remote | all | 2048 | 10 | 1 | 10.115 | 21.231 | 3.388 | 4.708 | 0.0 | 2.0 |
| R | sqlite | remote | all | 2048 | 20 | 1 | 19.013 | 38.739 | 6.117 | 9.148 | 0.0 | 2.0 |
| R | sqlite | remote | all | 2048 | 50 | 1 | 41.872 | 75.577 | 14.079 | 18.487 | 0.0 | 2.0 |
| k | sqlite | remote | all | 2048 | 10 | 1 | 10.053 | 21.244 | 3.356 | 4.752 | 0.0 | 2.0 |
| k | sqlite | remote | scoped | 2048 | 10 | 1 | 10.321 | 21.415 | 3.391 | 4.794 | 0.0 | 2.0 |
| k | sqlite | remote | all | 2048 | 10 | 2 | 10.937 | 25.691 | 2.931 | 8.961 | 0.0 | 4.0 |
| k | sqlite | remote | scoped | 2048 | 10 | 2 | 5.561 | 11.142 | 1.8 | 2.607 | 0.0 | 2.0 |
| k | sqlite | remote | all | 2048 | 10 | 4 | 15.597 | 41.249 | 3.967 | 25.739 | 0.0 | 8.0 |
| k | sqlite | remote | scoped | 2048 | 10 | 4 | 2.835 | 8.476 | 0.968 | 1.303 | 0.0 | 2.0 |
| n | http | local | all | 1024 | 10 | 1 | 9.841 | 17.508 | 1.867 | 2.647 | 4.397 | 0.88 |
| R | http | local | all | 2048 | 1 | 1 | 4.226 | 8.749 | 0.42 | 0.677 | 2.86 | 0.88 |
| R | http | local | all | 2048 | 5 | 1 | 9.427 | 27.521 | 1.607 | 2.591 | 4.278 | 0.88 |
| R | http | local | all | 2048 | 10 | 1 | 15.733 | 29.806 | 3.255 | 4.852 | 5.59 | 0.88 |
| n | http | local | all | 2048 | 10 | 1 | 15.733 | 29.806 | 3.255 | 4.852 | 5.59 | 0.88 |
| R | http | local | all | 2048 | 20 | 1 | 27.083 | 49.257 | 6.159 | 9.187 | 7.717 | 0.88 |
| R | http | local | all | 2048 | 50 | 1 | 50.18 | 97.588 | 12.977 | 17.396 | 12.075 | 1.0 |
| k | http | local | all | 2048 | 10 | 1 | 15.859 | 29.958 | 3.279 | 4.852 | 5.499 | 0.88 |
| k | http | local | scoped | 2048 | 10 | 1 | 15.657 | 29.997 | 3.251 | 4.812 | 5.538 | 0.88 |
| k | http | local | all | 2048 | 10 | 2 | 18.495 | 35.841 | 2.93 | 8.929 | 8.923 | 1.75 |
| k | http | local | scoped | 2048 | 10 | 2 | 9.065 | 15.704 | 1.685 | 2.536 | 3.776 | 0.88 |
| k | http | local | all | 2048 | 10 | 4 | 31.665 | 65.369 | 3.995 | 27.368 | 22.383 | 3.5 |
| k | http | local | scoped | 2048 | 10 | 4 | 5.767 | 14.963 | 0.818 | 1.119 | 3.431 | 0.88 |
| n | http | remote | all | 1024 | 10 | 1 | 11.203 | 18.826 | 1.888 | 2.622 | 5.609 | 2.0 |
| R | http | remote | all | 2048 | 1 | 1 | 5.649 | 11.342 | 0.442 | 0.779 | 4.113 | 2.0 |
| R | http | remote | all | 2048 | 5 | 1 | 10.192 | 28.961 | 1.713 | 2.671 | 4.915 | 2.0 |
| R | http | remote | all | 2048 | 10 | 1 | 18.286 | 32.88 | 3.596 | 5.225 | 7.216 | 2.0 |
| n | http | remote | all | 2048 | 10 | 1 | 18.286 | 32.88 | 3.596 | 5.225 | 7.216 | 2.0 |
| R | http | remote | all | 2048 | 20 | 1 | 29.65 | 55.232 | 6.42 | 9.657 | 9.158 | 2.0 |
| R | http | remote | all | 2048 | 50 | 1 | 55.731 | 104.71 | 14.107 | 18.825 | 13.47 | 2.0 |
| k | http | remote | all | 2048 | 10 | 1 | 16.949 | 30.582 | 3.459 | 5.1 | 6.593 | 2.0 |
| k | http | remote | scoped | 2048 | 10 | 1 | 17.088 | 32.877 | 3.397 | 5.067 | 6.426 | 2.0 |
| k | http | remote | all | 2048 | 10 | 2 | 33.643 | 56.172 | 5.226 | 19.352 | 16.973 | 4.0 |
| k | http | remote | scoped | 2048 | 10 | 2 | 11.614 | 20.742 | 1.859 | 2.939 | 5.731 | 2.0 |
| k | http | remote | all | 2048 | 10 | 4 | 41.705 | 72.649 | 5.064 | 56.282 | 34.205 | 8.0 |
| k | http | remote | scoped | 2048 | 10 | 4 | 9.089 | 31.852 | 1.121 | 1.631 | 5.332 | 2.0 |

- HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times understate a real deployment.
- With k > 1 indexes the PCS queries them in parallel threads, so the parts are summed over threads and can add up to more than the total; 'other' can then be negative.
- Each point: warm-up queries, then the workload repeated 5 times; median and p95 over all timed queries.
- The local vs remote I1 and route all vs scoped trade-offs of section 12 are the i1_mode and route columns here.

## E4_fetch: Payloads fetched / true results

| skew | workload | fetch_policy | queries | true_results | fetched | overhead | median_overhead_per_query |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0.0 | fixed_width_1 | all_l2 | 25 | 524 | 916 | 1.748 | 1.488 |
| 0.0 | fixed_width_5 | all_l2 | 25 | 2624 | 5440 | 2.073 | 2.048 |
| 0.0 | fixed_width_10 | all_l2 | 25 | 5202 | 9604 | 1.846 | 1.927 |
| 0.0 | fixed_width_20 | all_l2 | 25 | 9585 | 18512 | 1.931 | 1.943 |
| 0.0 | fixed_width_50 | all_l2 | 25 | 21624 | 40036 | 1.851 | 1.827 |
| 0.0 | uniform | all_l2 | 25 | 27401 | 41344 | 1.509 | 1.405 |
| 0.0 | realistic | all_l2 | 25 | 10969 | 19968 | 1.82 | 1.848 |
| 0.0 | fixed_width_1 | live_only | 25 | 524 | 524 | 1.0 | 1.0 |
| 0.0 | fixed_width_5 | live_only | 25 | 2624 | 2624 | 1.0 | 1.0 |
| 0.0 | fixed_width_10 | live_only | 25 | 5202 | 5202 | 1.0 | 1.0 |
| 0.0 | fixed_width_20 | live_only | 25 | 9585 | 9585 | 1.0 | 1.0 |
| 0.0 | fixed_width_50 | live_only | 25 | 21624 | 21624 | 1.0 | 1.0 |
| 0.0 | uniform | live_only | 25 | 27401 | 27401 | 1.0 | 1.0 |
| 0.0 | realistic | live_only | 25 | 10969 | 10969 | 1.0 | 1.0 |
| 0.5 | fixed_width_1 | all_l2 | 25 | 503 | 1024 | 2.036 | 1.939 |
| 0.5 | fixed_width_5 | all_l2 | 25 | 2649 | 4628 | 1.747 | 1.673 |
| 0.5 | fixed_width_10 | all_l2 | 25 | 5561 | 12704 | 2.284 | 1.925 |
| 0.5 | fixed_width_20 | all_l2 | 25 | 11473 | 21253 | 1.852 | 1.476 |
| 0.5 | fixed_width_50 | all_l2 | 25 | 25061 | 38917 | 1.553 | 1.514 |
| 0.5 | uniform | all_l2 | 25 | 29960 | 39557 | 1.32 | 1.263 |
| 0.5 | realistic | all_l2 | 25 | 12084 | 19968 | 1.652 | 1.816 |
| 0.5 | fixed_width_1 | live_only | 25 | 503 | 503 | 1.0 | 1.0 |
| 0.5 | fixed_width_5 | live_only | 25 | 2649 | 2649 | 1.0 | 1.0 |
| 0.5 | fixed_width_10 | live_only | 25 | 5561 | 5561 | 1.0 | 1.0 |
| 0.5 | fixed_width_20 | live_only | 25 | 11473 | 11473 | 1.0 | 1.0 |
| 0.5 | fixed_width_50 | live_only | 25 | 25061 | 25061 | 1.0 | 1.0 |
| 0.5 | uniform | live_only | 25 | 29960 | 29960 | 1.0 | 1.0 |
| 0.5 | realistic | live_only | 25 | 12084 | 12084 | 1.0 | 1.0 |
| 0.9 | fixed_width_1 | all_l2 | 25 | 492 | 1016 | 2.065 | 2.065 |
| 0.9 | fixed_width_5 | all_l2 | 25 | 2706 | 5060 | 1.87 | 1.431 |
| 0.9 | fixed_width_10 | all_l2 | 25 | 6041 | 10377 | 1.718 | 1.712 |
| 0.9 | fixed_width_20 | all_l2 | 25 | 13375 | 19904 | 1.488 | 1.552 |
| 0.9 | fixed_width_50 | all_l2 | 25 | 26778 | 36096 | 1.348 | 1.332 |
| 0.9 | uniform | all_l2 | 25 | 30371 | 37896 | 1.248 | 1.405 |
| 0.9 | realistic | all_l2 | 25 | 8623 | 16256 | 1.885 | 2.04 |
| 0.9 | fixed_width_1 | live_only | 25 | 492 | 492 | 1.0 | 1.0 |
| 0.9 | fixed_width_5 | live_only | 25 | 2706 | 2706 | 1.0 | 1.0 |
| 0.9 | fixed_width_10 | live_only | 25 | 6041 | 6041 | 1.0 | 1.0 |
| 0.9 | fixed_width_20 | live_only | 25 | 13375 | 13375 | 1.0 | 1.0 |
| 0.9 | fixed_width_50 | live_only | 25 | 26778 | 26778 | 1.0 | 1.0 |
| 0.9 | uniform | live_only | 25 | 30371 | 30371 | 1.0 | 1.0 |
| 0.9 | realistic | live_only | 25 | 8623 | 8623 | 1.0 | 1.0 |

- One index of n = 4096 records per skew; local I1, route all.
- Counts are deterministic for a given dataset and workload, so E4 has no repeats.
- With live_only the PCS fetches only live matches, so overhead is 1 by construction.

## E5_tradeoffs: Delta vs freshness and query cost; rekeying cost

| part | delta_s | rekey_payloads | batches | active_indexes | mean_buffer_age_s | total_median_ms | total_p95_ms | merge_total_s | merge_us_per_record | bytes_down_per_record | bytes_up_per_record |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| delta | 10 |  | 120 | 6 | 5.0 | 12.517 | 31.264 | 2.094 |  |  |  |
| delta | 30 |  | 40 | 4 | 15.0 | 14.053 | 32.66 | 1.416 |  |  |  |
| delta | 60 |  | 20 | 2 | 29.5 | 12.32 | 28.791 | 1.638 |  |  |  |
| delta | 120 |  | 10 | 4 | 59.9 | 14.444 | 33.097 | 0.686 |  |  |  |
| delta | 300 |  | 4 | 1 | 148.7 | 10.34 | 22.996 | 1.212 |  |  |  |
| rekey |  | False |  |  |  | 704.355 | 732.822 |  | 687.8 | 1888.7 | 2124.3 |
| rekey |  | True |  |  |  | 1070.008 | 1222.533 |  | 1044.9 | 3992.7 | 4228.3 |

- Delta rows: records arrive at 2.0 per second for 1200 s of simulated time; every Delta the PCS builds a batch and consolidates (s = 4).
- Rekey rows: 4 batches of 256 records, merged with s = 2.
- Local vs remote I1 and route all vs scoped: see E3.
