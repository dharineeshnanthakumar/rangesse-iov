# A3 diagnostic (2026-11-27)

**Scope.** This used the cached `--full` traces only. The one simulation re-run was A3's public
calibration prior: 1800 s, seed + 3000. It wasn't cached, and A3's speed table comes from it. Its road
speeding rates came out identical to the ones the run recorded in `A3.json` (asserted). The scripts are
in `a3_diagnostic/`.

**Outcome: not resolved.** No code bug was found. The three causes below are rule and design choices
that need decisions (QUESTIONS.md #95–#97). A3 is withheld from RESULTS.md until those are decided.

## 1. The baseline's accuracy is 0.37–0.41 on targets that are 50% speeding

**How it is computed** (`vehicle.py`, `score.py` `score_a3`):
- **m** is V's presence in W divided by the 5 s report interval.
- **Baseline:** P = 1 − (1 − p)^m, where p is the public share of records over the limit for V's road
  type. The baseline guesses "speeding" when P > 0.5.
- **Attack:** P = 1 − C(n − c, m) / C(n, m), where n is the records in the given indexes and c is the
  estimated number over V's limit. It guesses "speeding" when P > 0.5.
- **Accuracy:** the share of targets guessed right, for both the attack and the baseline.

**Confusion matrices.** Main area, (1, 1), seed 1, `realistic_limits`, `all_l2`, 500 targets, 250
speeding. Rows are the truth, columns the guess.

| | attack: speeding | attack: not | baseline: speeding | baseline: not |
|---|---|---|---|---|
| truly speeding (250) | 54 | 196 | 69 | 181 |
| truly not (250) | 72 | 178 | 134 | 116 |

That gives the attack 0.464 accuracy (AUC 0.48) and the baseline 0.370 (AUC 0.32).

**Why the baseline is worse than a constant guess.** Speeding is anti-correlated with m: a fast vehicle
crosses the area in fewer reports. With p ≈ 0.03, the baseline guesses "speeding" exactly when m ≥ 23,
so it is wrong in the larger group both times:

| road, visit length | speeding | not |
|---|---|---|
| urban, short (m < 23) | 138 | 98 |
| urban, long (m ≥ 23) | 60 | 115 |

## 2. Confident negatives

**Without past windows: 0 confident negatives** in all 180 rows of the run (every seed, setting and
workload). The error rate is therefore undefined, not 0.

**Why.** The client runs with `i1_mode = "local"`, the default. It does not search an index whose C
array shows no records in range (`index.py` `query_index`). So the cloud never sees a search come back
empty: across 10,765 searches in one stream, none has 0 responses. A3's rule ("a speeding query
searched V's index and fetched nothing") cannot fire.

**With past windows:** the rule fires when an index's matches fall outside the query's time window,
which the attacker cannot see. About 47% of these confident negatives are wrong (60 of 127 in the main
area, (1, 1), seed 1).

## 3. Sparse (1, 1): upper bound against the pipeline

Means over 5 seeds, 500 targets each.

| stream | pipeline accuracy (AUC) | upper bound, V's indexes (AUC) | upper bound, V's records (AUC) | baseline |
|---|---|---|---|---|
| `live_only`, no past windows | 0.43 (0.44) | **0.86 (0.93)** | **0.92 (0.98)** | 0.39 |
| `all_l2` | 0.46 (0.47) | 0.56 (0.77) | 0.57 (0.81) | 0.39 |

**What the upper bounds use.** Both know each query's true range and what it returned. From those they
narrow each record's possible speeds, then take P(over its road's limit) from the prior within those
speeds:
- **"V's indexes"** pools every record in W of the indexes that held V's records, at any time.
- **"V's records"** uses V's own records only.

**The `all_l2` upper bound uses only "returned" evidence,** because it can't tell which records a query
was eligible to fetch. So it is a lower bound on what an attacker could do there.

The pipeline is far below 0.53 everywhere. Its AUC below 0.5 comes from the m effect in §1.

**Where the signal is lost** (sparse (1, 1), no past windows, seed 1; each row replaces one input of
the pipeline with ground truth):

| attacker | accuracy | AUC |
|---|---|---|
| pipeline | 0.47 | 0.49 |
| true top-end record of every index (orientation) | 0.44 | 0.46 |
| true c over the given indexes | 0.50 | 0.53 |
| true c over the indexes that ever held the area's W records | 0.57 | 0.65 |

**Conclusions.**
- **A1's orientation is not the bottleneck.** In the main area, A1's top end is truly the fastest record
  in only 7 of 54 orders. But fixing it changes nothing, because the evidence it feeds is already
  diluted.
- **The loss is in what the attack is given and how it pools.** The targets get the indexes alive at
  the *end* of the run: about 1.2 consolidated indexes holding ~505 records, against V's ~14. The
  evidence on V's small level-0 index, gathered while it existed, is never used. A3 then pools c and n
  over the whole area, which leaves almost nothing V-specific.
