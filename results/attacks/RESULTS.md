# Attack evaluation results (`--full`, docs/ATTACKS.md v0.1.5)

**Run.**
- **Profile and data:** profile `full` at commit `fab8a09`, using leakage-only traces (#94).
- **Timing:** started 2026-11-27 10:40, finished 15:25 (4 h 46 min).
- **Memory:** peak 7.0 GB for the whole process tree.
- **Seeds:** 3 for A1/A2 and 5 for everything else.
- **Intervals:** each entry is the mean ± the half-width of a 95% confidence interval over seeds, using Student t with n − 1 degrees of freedom.
- **Full data:** per-seed rows and every checkpoint are in the CSVs next to this file.
- **Rescoring:** A1/A2's common final checkpoint was added afterwards (commit `b1fbe20`) by rerunning A1/A2 on the cached traces. No trace was regenerated.
- **A3 rescoring:** A3 was rescored afterwards per #95–#97 (commit `49b6b9c`), from the cached traces. Only the public calibration simulation was rerun, and its rates were asserted equal to the run's.
  - The rescore ran with `OPENBLAS_NUM_THREADS=1`. A first attempt with default BLAS threading oversubscribed 8 cores (load 36) and finished nothing in 30 min. It was stopped; its logs are in `logs/a3rescore.attempt*`.
- **Test suite:** `test_batching.py::test_parallel_builds[4]` failed once in the full suite under load (1030 passed, 1 failed). Rerun alone it passes (`tests/test_batching.py`: 39 passed, 2026-11-28), so that failure is noted as load-dependent.

**Consistency check** (`python -m rangesse.attacks.consistency`; this replaces the lost exit code): **PASS**.
- Checked before the rescoring (`consistency_as_run.json`), after the A1/A2 common final checkpoint, and again on 2026-11-28 after the A3 rescore (`consistency.json`, this run): all seven checks pass.
- After the A3 rescore, the A3 CSVs and summaries equal the rescored task results: 1620 A3 rows and 540 A3_balance rows.
- All 23 planned tasks have results under their keys at `fab8a09`.
- Every (attack, setting, seed) row is present.
- The CSVs and summaries equal the task results.
- All 23 traces are cached, with manifests matching the commit, a clean tree and the mode.
- Every task has a recorded time, and the memory log shows no low-memory stop.

**Reproducibility caveat.**
- A1's spectral step calls ARPACK (`eigsh`) without a starting vector, so its result varies slightly from one run to the next.
- **τ-b PQ-tree reproduces exactly.**
- τ-b spectral varies by about 0.01. A2, which uses the spectral positions through the hybrid order, varies by at most 0.4 km/h of MAE, with a mean of 0.02.
- Checked by rescoring the run's fixed checkpoints: 993 of 1,572 rows differed within those bounds (`A1.json` → `common_final.reproduction_check`).
- The differences are far inside the intervals below, but they are not zero.

## A1: order recovery (cloud), Kendall τ-b over touched records

The baseline is a random order, τ-b = 0. Two tables follow.

**By checkpoint.** Workload `realistic_limits`, fetch `all_l2`, main variant. "Common final" is the smallest of the three seeds' last visible query counts, so all seeds are pooled there. Each seed's own last count is kept in the CSVs, labelled `final_single_seed`.

| queries seen | seeds | queries asked | τ-b PQ-tree | τ-b spectral | baseline τ-b |
|---|---|---|---|---|---|
| 10 | 3 | 632 ± 20 | 0.33 ± 0.29 | 0.20 ± 0.37 | 0.00 ± 0.00 |
| 30 | 3 | 736 ± 79 | 0.33 ± 0.29 | 0.24 ± 0.56 | 0.00 ± 0.00 |
| 100 | 3 | 1114 ± 393 | 0.29 ± 0.32 | 0.20 ± 0.15 | 0.00 ± 0.00 |
| 300 | 3 | 1531 ± 640 | 0.25 ± 0.17 | 0.21 ± 0.13 | 0.00 ± 0.00 |
| 1000 | 3 | 2622 ± 822 | 0.23 ± 0.10 | 0.23 ± 0.06 | 0.00 ± 0.00 |
| 3000 | 3 | 5354 ± 768 | 0.27 ± 0.10 | 0.26 ± 0.09 | 0.00 ± 0.00 |
| 5000 | 3 | 7972 ± 808 | 0.28 ± 0.05 | 0.26 ± 0.08 | 0.00 ± 0.00 |
| 10000 | 3 | 14310 ± 799 | 0.31 ± 0.03 | 0.28 ± 0.04 | 0.00 ± 0.00 |
| 10348 (common final) | 3 | 14745 ± 825 | 0.31 ± 0.02 | 0.28 ± 0.06 | 0.00 ± 0.00 |

**At the common final checkpoint, every stream.** No index hit the 120 s PQ-tree cap.

| workload | fetch | variant | queries seen | τ-b PQ-tree | τ-b spectral | indexes capped |
|---|---|---|---|---|---|---|
| uniform | all_l2 | main | 8965 | 0.37 ± 0.12 | 0.55 ± 0.05 | 0.0 ± 0.0 |
| uniform | live_only | main | 8965 | 0.68 ± 0.17 | 0.82 ± 0.15 | 0.0 ± 0.0 |
| fixed:1 | all_l2 | main | 3535 | 0.49 ± 0.21 | 0.53 ± 0.18 | 0.0 ± 0.0 |
| fixed:1 | live_only | main | 3535 | 0.35 ± 0.10 | 0.59 ± 0.03 | 0.0 ± 0.0 |
| fixed:5 | all_l2 | main | 5404 | 0.59 ± 0.05 | 0.65 ± 0.19 | 0.0 ± 0.0 |
| fixed:5 | live_only | main | 5404 | 0.53 ± 0.22 | 0.67 ± 0.25 | 0.0 ± 0.0 |
| fixed:10 | all_l2 | main | 5879 | 0.59 ± 0.08 | 0.64 ± 0.04 | 0.0 ± 0.0 |
| fixed:10 | live_only | main | 5879 | 0.60 ± 0.19 | 0.80 ± 0.09 | 0.0 ± 0.0 |
| fixed:20 | all_l2 | main | 6175 | 0.52 ± 0.00 | 0.57 ± 0.08 | 0.0 ± 0.0 |
| fixed:20 | live_only | main | 6175 | 0.61 ± 0.12 | 0.90 ± 0.07 | 0.0 ± 0.0 |
| fixed:50 | all_l2 | main | 7064 | 0.35 ± 0.06 | 0.35 ± 0.18 | 0.0 ± 0.0 |
| fixed:50 | live_only | main | 7064 | 0.60 ± 0.07 | 0.86 ± 0.04 | 0.0 ± 0.0 |
| realistic_limits | all_l2 | main | 10348 | 0.31 ± 0.02 | 0.28 ± 0.06 | 0.0 ± 0.0 |
| realistic_limits | live_only | main | 10348 | 0.51 ± 0.15 | 0.49 ± 0.17 | 0.0 ± 0.0 |
| uniform | live_only | no_past_windows | 8965 | 0.93 ± 0.05 | 0.90 ± 0.06 | 0.0 ± 0.0 |
| fixed:10 | live_only | no_past_windows | 5879 | 0.77 ± 0.02 | 0.79 ± 0.11 | 0.0 ± 0.0 |
| realistic_limits | live_only | no_past_windows | 10348 | 0.49 ± 0.17 | 0.46 ± 0.15 | 0.0 ± 0.0 |
| uniform | all_l2 | scoped_route | 8825 | 0.37 ± 0.12 | 0.53 ± 0.03 | 0.0 ± 0.0 |
| fixed:10 | all_l2 | scoped_route | 5780 | 0.58 ± 0.08 | 0.64 ± 0.03 | 0.0 ± 0.0 |
| realistic_limits | all_l2 | scoped_route | 10183 | 0.31 ± 0.03 | 0.28 ± 0.06 | 0.0 ± 0.0 |

## A2: value recovery (cloud), at the common final checkpoint

Setup:
- **Estimator:** interval estimator, with the workload-fit orientation, scored over touched records.
- **Prior:** matched. The last column uses the mismatched prior instead.
- **Baseline:** the prior's median for every record.
- **Advantage:** baseline MAE − attack MAE, so a positive value means the attack does better than the baseline.

| workload | fetch | queries seen | MAE km/h | baseline MAE (prior median) | advantage | advantage, mismatched prior |
|---|---|---|---|---|---|---|
| uniform | all_l2 | 8965 | 12.6 ± 1.0 | 8.9 ± 0.4 | -3.6 ± 0.9 | -3.2 ± 5.9 |
| uniform | live_only | 8965 | 7.5 ± 0.6 | 9.0 ± 0.4 | 1.4 ± 0.9 | 2.4 ± 5.6 |
| fixed:1 | all_l2 | 3535 | 10.6 ± 3.7 | 9.0 ± 0.3 | -1.6 ± 4.0 | 1.5 ± 1.0 |
| fixed:1 | live_only | 3535 | 11.3 ± 6.0 | 9.0 ± 0.4 | -2.3 ± 6.2 | 2.4 ± 4.2 |
| fixed:5 | all_l2 | 5404 | 6.7 ± 2.3 | 9.1 ± 0.3 | 2.3 ± 2.5 | 3.0 ± 4.4 |
| fixed:5 | live_only | 5404 | 8.3 ± 4.2 | 9.1 ± 0.4 | 0.7 ± 4.6 | 0.4 ± 1.5 |
| fixed:10 | all_l2 | 5879 | 6.5 ± 0.9 | 9.0 ± 0.4 | 2.5 ± 0.7 | 5.2 ± 3.0 |
| fixed:10 | live_only | 5879 | 5.5 ± 1.3 | 9.0 ± 0.4 | 3.5 ± 1.6 | 3.5 ± 2.2 |
| fixed:20 | all_l2 | 6175 | 8.3 ± 0.7 | 9.0 ± 0.8 | 0.7 ± 0.6 | 2.2 ± 5.2 |
| fixed:20 | live_only | 6175 | 4.4 ± 0.5 | 9.0 ± 0.8 | 4.7 ± 1.3 | 3.6 ± 0.7 |
| fixed:50 | all_l2 | 7064 | 11.5 ± 1.9 | 9.0 ± 0.6 | -2.5 ± 1.5 | 1.9 ± 6.1 |
| fixed:50 | live_only | 7064 | 6.8 ± 0.8 | 9.1 ± 0.7 | 2.2 ± 1.6 | 1.6 ± 6.3 |
| realistic_limits | all_l2 | 10348 | 30.0 ± 1.9 | 32.0 ± 0.9 | 2.0 ± 1.6 | -4.5 ± 5.1 |
| realistic_limits | live_only | 10348 | 38.1 ± 3.8 | 42.3 ± 2.1 | 4.2 ± 5.2 | -15.1 ± 2.7 |

## A3: per-vehicle speeding inference (cloud), by (n_min, k_min) × area type

Rescored from the cached traces under #95–#97 (commit `49b6b9c`, 70 min; `A3.json` → `a3_rescored`). All six attacked settings were rescored; none is marked "not rescored". The 2026-11-27 diagnostic that withheld the earlier table is in `A3_DIAGNOSTIC.md`.

Setup:
- **Targets:** 500 per seed, about 50% speeding by construction. Speeding means over the posted limit of V's road.
- **Attack:** uses every index that held the area's records for W at any time, including indexes later consolidated. Each index is scored on its own c and n, and the indexes are combined by presence overlap. Cloud-logged information and the public prior only. There are no confident negatives (#96).
- **Fitted baseline:** P(speeding | road type, m), fitted on the public calibration simulation (#95).
- **Upper bound (scoring side):** knows which indexes held V's records, plus each query's true range and what it returned. It narrows each record's speed and pools the W records of V's indexes as P = 1 − ∏(1 − P_r).
- **Advantage:** attack minus fitted baseline. It is shown for accuracy and for AUC.

**Stream: `realistic_limits`, all_l2, main variant.**

| (n_min, k_min) | area | attack acc | attack AUC | baseline acc | baseline AUC | upper bound acc | upper bound AUC | advantage (acc) | advantage (AUC) |
|---|---|---|---|---|---|---|---|---|---|
| (1, 1) | main | 0.43 ± 0.01 | 0.38 ± 0.02 | 0.52 ± 0.03 | 0.69 ± 0.03 | 0.50 ± 0.00 | 0.52 ± 0.01 | -0.09 ± 0.04 | -0.31 ± 0.04 |
| (16, 3) | main | 0.43 ± 0.01 | 0.38 ± 0.01 | 0.52 ± 0.03 | 0.69 ± 0.03 | 0.50 ± 0.01 | 0.52 ± 0.01 | -0.09 ± 0.04 | -0.30 ± 0.04 |
| (64, 5) | main | 0.43 ± 0.03 | 0.39 ± 0.02 | 0.52 ± 0.03 | 0.68 ± 0.03 | 0.50 ± 0.01 | 0.52 ± 0.01 | -0.10 ± 0.04 | -0.30 ± 0.03 |
| (256, 10) | main | 0.45 ± 0.03 | 0.40 ± 0.02 | 0.52 ± 0.03 | 0.68 ± 0.04 | 0.50 ± 0.01 | 0.53 ± 0.01 | -0.08 ± 0.06 | -0.28 ± 0.05 |
| (1, 1) | sparse | 0.60 ± 0.03 | 0.66 ± 0.06 | 0.57 ± 0.10 | 0.67 ± 0.05 | 0.56 ± 0.03 | 0.78 ± 0.03 | 0.03 ± 0.10 | -0.01 ± 0.03 |
| (16, 3) | sparse | 0.55 ± 0.05 | 0.57 ± 0.02 | 0.58 ± 0.10 | 0.66 ± 0.04 | 0.55 ± 0.04 | 0.75 ± 0.04 | -0.03 ± 0.05 | -0.09 ± 0.04 |
| (64, 5) | sparse | not attacked: too few indexes | | | | | | | |
| (256, 10) | sparse | not attacked: too few indexes | | | | | | | |

**Stream: `realistic_limits`, live_only, no past windows.**

| (n_min, k_min) | area | attack acc | attack AUC | baseline acc | baseline AUC | upper bound acc | upper bound AUC | advantage (acc) | advantage (AUC) |
|---|---|---|---|---|---|---|---|---|---|
| (1, 1) | main | 0.40 ± 0.03 | 0.37 ± 0.01 | 0.52 ± 0.03 | 0.69 ± 0.03 | 0.50 ± 0.00 | 0.55 ± 0.02 | -0.13 ± 0.03 | -0.32 ± 0.03 |
| (16, 3) | main | 0.40 ± 0.03 | 0.37 ± 0.01 | 0.52 ± 0.03 | 0.69 ± 0.03 | 0.50 ± 0.00 | 0.55 ± 0.01 | -0.12 ± 0.03 | -0.32 ± 0.03 |
| (64, 5) | main | 0.40 ± 0.02 | 0.37 ± 0.01 | 0.52 ± 0.03 | 0.68 ± 0.03 | 0.51 ± 0.01 | 0.54 ± 0.02 | -0.12 ± 0.03 | -0.31 ± 0.03 |
| (256, 10) | main | 0.41 ± 0.02 | 0.38 ± 0.02 | 0.52 ± 0.03 | 0.68 ± 0.04 | 0.51 ± 0.00 | 0.55 ± 0.02 | -0.12 ± 0.04 | -0.30 ± 0.03 |
| (1, 1) | sparse | 0.63 ± 0.04 | 0.77 ± 0.08 | 0.57 ± 0.10 | 0.67 ± 0.05 | 0.86 ± 0.01 | 0.93 ± 0.02 | 0.06 ± 0.11 | 0.10 ± 0.05 |
| (16, 3) | sparse | 0.55 ± 0.05 | 0.58 ± 0.04 | 0.58 ± 0.10 | 0.66 ± 0.04 | 0.86 ± 0.02 | 0.92 ± 0.01 | -0.03 ± 0.06 | -0.08 ± 0.06 |
| (64, 5) | sparse | not attacked: too few indexes | | | | | | | |
| (256, 10) | sparse | not attacked: too few indexes | | | | | | | |

**Indexes, vehicles per index and indexing delay** (unchanged by the rescore).

| (n_min, k_min) | area | indexes | vehicles per index (median) | indexing delay median s | p90 s | unindexed at end |
|---|---|---|---|---|---|---|
| (1, 1) | main | 468 ± 1 | 10.0 ± 0.0 | 30 ± 0 | 50 ± 0 | 8 ± 22 (0.0%) |
| (16, 3) | main | 462 ± 2 | 10.0 ± 0.0 | 30 ± 0 | 50 ± 0 | 19 ± 21 (0.1%) |
| (64, 5) | main | 406 ± 4 | 10.9 ± 0.3 | 30 ± 0 | 50 ± 0 | 209 ± 103 (0.7%) |
| (256, 10) | main | 129 ± 2 | 16.6 ± 0.7 | 80 ± 0 | 186 ± 7 | 1036 ± 258 (3.6%) |
| (1, 1) | sparse | 19012 ± 230 | 1.0 ± 0.0 | 0 ± 0 | 0 ± 0 | 0 ± 0 (0.0%) |
| (16, 3) | sparse | 419 ± 17 | 3.0 ± 0.0 | 1294 ± 118 | 3972 ± 470 | 2312 ± 448 (7.7%) |
| (64, 5) | sparse | 105 ± 9 | 5.0 ± 0.0 | 3456 ± 377 | 9816 ± 1178 | 5917 ± 789 (19.7%) |
| (256, 10) | sparse | 0 ± 0 | – | – | – | 29989 ± 13 (100.0%) |

How to read it:
- **Sparse areas, live_only without past windows, (1, 1):** the attack beats the fitted baseline on AUC (+0.10 ± 0.05; 0.77 vs 0.67). Its accuracy advantage (+0.06 ± 0.11) is not significant. It stays well below the ceiling (0.86 / 0.93).
- **Sparse (16, 3) and every `all_l2` setting:** the attack does not beat the baseline.
- **Main area:** the attack is anti-predictive (AUC 0.37–0.40) and loses to the fitted baseline by 0.08–0.13 accuracy and ~0.30 AUC. The fitted baseline alone gets AUC 0.68–0.69 from the m effect (`A3_DIAGNOSTIC.md` §1). The likely cause, not verified: the attack's probability rises with m (more draws in the hypergeometric) while speeding falls with m.
- **The upper bound is no ceiling in the main area** (accuracy 0.50, AUC 0.52–0.55). With ~10 vehicles per index, pooling every W record of V's indexes saturates P near 1, so it guesses "speeding" for nearly everyone (main, (1, 1), seed 1, `all_l2`: 99.4% of targets get P > 0.5; median P = 1.0). Only in sparse areas, with 1–3 vehicles per index, does it measure what the leakage allows.
- **Earlier columns dropped:** the confident-negative columns are gone (#96). The indexing columns are unchanged from the run.

## A6a: speed per visit (RSU)

Pooled over the 9 RSUs: the visit-weighted MAE per seed, then the interval over seeds. The baseline is the prior's median.

| estimator | MAE km/h | baseline MAE (prior median) | advantage |
|---|---|---|---|
| main | 5.9 ± 1.2 | 22.8 ± 1.0 | 16.9 ± 1.6 |
| naive | 10.5 ± 1.4 | 22.8 ± 1.0 | 12.4 ± 1.7 |

## A6b: query timing (RSU)

The share of the cloud's queries whose fetch time one RSU learns, pooled over the 9 RSUs and weighted by queries. There is no baseline: the learnt count equals the count the spec predicts in every row. It is the same for every workload and fetch policy, because it depends only on which RSU holds the envelopes that queries fetch.

| workload | fetch | share of queries timed by one RSU |
|---|---|---|
| fixed:10 | all_l2 | 26.2 ± 1.1 % |
| fixed:10 | live_only | 26.2 ± 1.1 % |
| realistic_limits | all_l2 | 26.2 ± 1.1 % |
| realistic_limits | live_only | 26.2 ± 1.1 % |
| uniform | all_l2 | 26.2 ± 1.1 % |
| uniform | live_only | 26.2 ± 1.1 % |

## A6c: linking sessions across neighbouring RSUs (COLLUSION EXPERIMENT)

Accuracy of picking the right next session, against picking at random among the candidates. Links scored are per seed, summed over 24 RSU pairs.

| vehicles | per RSU | links scored | accuracy | random baseline | advantage |
|---|---|---|---|---|---|
| 10 | 1.1 ± 0.0 | 104 ± 21 | 1.00 ± 0.01 | 0.95 ± 0.03 | 0.05 ± 0.03 |
| 30 | 3.3 ± 0.0 | 328 ± 33 | 0.99 ± 0.01 | 0.83 ± 0.02 | 0.16 ± 0.02 |
| 60 | 6.7 ± 0.0 | 913 ± 43 | 0.98 ± 0.01 | 0.72 ± 0.03 | 0.25 ± 0.02 |

## What surprised me

1. **A3's fitted baseline beats the attack in the main area.** Speeding is anti-correlated with presence (fast vehicles leave fewer records), so road type plus m alone gives AUC 0.69. The leakage helps only in sparse areas without past windows, at (1, 1). The earlier flat +0.07 came from a baseline that predicted backwards (`A3_DIAGNOSTIC.md`).
2. **A1's top end is truly the fastest record in only 7 of 54 orders** on the realistic workload (main area, (1, 1)). This matches τ-b ≈ 0.3 there.
3. **`all_l2` dummies hurt A1 only on some workloads.** They cut τ-b-PQ by 0.2–0.3 on uniform, fixed:50 and realistic workloads, but not on fixed:1/5/10. With them, A2 on uniform queries does worse than guessing the median (−3.6 km/h).
