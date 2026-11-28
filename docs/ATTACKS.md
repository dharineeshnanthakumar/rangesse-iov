# Attack Evaluation Specification (v0.1.6)

Nov 26, 2026 · @Saran Prithvick

## 1. Goal and scope

The specs define exactly what the cloud and the RSUs learn. This evaluation measures what that leakage is worth to an attacker, by running concrete attacks on the exported adversary views and scoring them against ground truth.

**Claims the results should support or refute**

1. How much of the speed order inside an index the cloud can rebuild from queries, and how fast that grows with the number of queries (A1).
2. How accurately the cloud can then estimate actual speeds, given public knowledge of typical speeds (A2).
3. That the n_min / k_min rule stops the cloud from learning facts about one targeted vehicle, and by how much (A3).
4. What an untrusted RSU learns from timing alone, including a physical side channel: how long a vehicle stays in range reveals its speed (A6).

**In scope:** A1, A2, A3 and A6 (core); A4 and A5 (optional, if time allows).

**Out of scope:** new defences. If an attack succeeds, it is reported and discussed, and mitigations go to future work. Attacks never change the scheme's code.

**Relation to other documents:** the Phase 1 spec (`docs/SPEC.md`), the Phase 2 spec (`docs/SPEC_PHASE2.md`) and the trace export format (`docs/TRACE_FORMAT.md`). This spec adds no protocol changes.

## 2. Attacker models and rules

Each attack runs as one of two attackers. An attacker sees only its own adversary-view file and the prior knowledge listed here; ground truth is used only to score the result.

|   |   |   |
|---|---|---|
|Attacker|Sees (from the trace export)|Prior knowledge allowed|
|**Cloud**|Its own adversary view: uploads (index ids, entry counts, payload rids), searches (tokens, response sizes), payload fetches (rid sets), merges, deletions, with times. Queries are segmented, the standard assumption in this literature|A public speed distribution (A2); that a target vehicle was in a given area during a given window (A3); the general shape of the query workload, e.g. that threshold queries for speeding are common (stated per experiment)|
|**RSU**|Its own adversary view only: submissions (time, session, digest, size), flushes, acks, fetch_unsent calls, with times|Its own position and coverage radius, the road layout around it, and the positions of neighbouring RSUs, which are visible street furniture (A6)|

**Collusion** between RSUs, or between an RSU and the cloud, is assumed away by the Phase 2 spec. A collusion experiment may run only if it is labelled as one in its name and output, and it is reported separately.

**Rules that make the results trustworthy**

1. **Separation.** Attack code imports only the adversary-view loader. Ground truth is loaded only by the scoring code, which receives the attack's output and never passes anything back. A test checks the imports.
2. **No leakage through the harness.** Attacks never receive config values, seeds or labels that the real attacker would not know: no query ranges, no vehicle ids, no region locations. If an experiment grants extra knowledge (for example, A3's target presence), it is passed through an explicit, named "prior knowledge" object and listed in the output.
3. **Baselines for every attack.** Each attack is compared with an attacker who has the same prior knowledge but no leakage (for example, guessing from the public speed distribution alone). Results are reported as advantage over that baseline, not only as raw accuracy.
4. **Repeatability.** Every run records its seeds, dataset, workload and parameters, and can be re-run exactly.

## 3. A1: order reconstruction (cloud)

Each query fetches one TDAG node per index, which is a contiguous run of that index's speed-sorted records. Many such runs constrain the hidden order the way overlapping intervals constrain a line. A1 measures how much of that order the cloud recovers.

**Step 1: who owns which record id.** The cloud attributes every payload rid to an index:

- **After a build:** a build uploads its payloads, then its index.
- **After a merge:** the merged index owns the union of its parents' rids, minus the purge set.

This step is scored too. If it is less than perfect, report why.

**Step 2: one set per index per query.** For each query, split the fetched rid set by owning index. Under `all_l2`, each set is the node's whole list, including false positives and dummy entries. A dummy carries the rid of a random record of the same index, which may lie outside the node's run. So dummies add noise that breaks the clean interval structure. Under `live_only`, each set is exactly the matching records.

**Step 3: rebuild the order, with two attack variants.**

1. **PQ-tree (exact).** Treat each set as "these records are consecutive" and build a PQ-tree (consecutive-ones property). Sets that contradict the tree, typically because of dummies, are dropped one at a time, and the number dropped is reported. The output is a partial order, up to reflection. For the PQ-tree's own figures, a P-node's children are laid out by a neutral key (the smallest rid below each), so the score reflects only what Q-nodes fix (#82).
2. **Spectral seriation (noise-tolerant).** Build the record–record co-occurrence matrix from all sets, and order the records by the Fiedler vector of its graph Laplacian. The output is a total order, up to reflection.

**Metrics, per index, then weighted by index size**

- **Kendall's τ-b** between the recovered order and the true speed order. Equal speeds count as ties, not errors. Each Q-node of a PQ-tree can be reversed on its own, so a tree has no single reflection. The main figure uses the tree's frontier with the better global reflection, which is the realistic attacker. A second figure orients each Q-node by ground truth and is labelled as an oracle upper bound.
- **Resolution** (PQ-tree only): the share of record pairs whose lowest common ancestor is a Q-node, so their relative order is fixed.
- Both reported against the number of queries observed: 10, 30, 100, 300, 1,000, 3,000 and 10,000, scored on prefixes of one run per seed. Checkpoints count queries the cloud actually sees (some queries touch no index); the number of queries asked is recorded alongside. Under `live_only`, queries with past windows fetch only in-window matches, which aren't contiguous; the number of sets dropped is reported, and a variant labelled "no past windows" gives an upper bound (#83). The simulation makes no deletes, so deletion leakage is not evaluated.

**Baseline:** a random order, with expected τ-b of 0.

**Correctness check:** on tiny indexes (n ≤ 8), the PQ-tree result must match a brute-force enumeration of all orders consistent with the sets.

## 4. A2: value reconstruction (cloud)

Once the order is known, public statistics about typical speeds turn ranks into estimated speeds. A2 measures how close those estimates get to the real speeds.

**Method: quantile matching.** For each index, take A1's recovered order. In an index of n records, the record at rank i gets the prior distribution's quantile at (i + 0.5) / n. Use the hybrid order: the PQ-tree's fixed constraints, with each P-node's children arranged by their spectral-seriation position. This keeps every order the tree fixes and adds the nesting signal of threshold queries. Report A2 with both the hybrid and the pure spectral order. A3 uses the hybrid order (#82).

**Main estimator: interval-averaged quantile matching (#86).** A record's rank is known only within a range: the span of its enclosing P-node block in the hybrid order, or a single position where a Q-node fixes it. Its estimate is the mean of the prior's quantiles over that range. When the order is uncertain, this shrinks towards the median; when it is pinned, it stays precise. Plain quantile matching on the hybrid order is reported as the "naive" variant; the pure spectral order uses plain quantile matching. Records that no query fetched get the prior median directly (#85). Results are scored over touched records (main) and over all records (secondary).

**Choosing the orientation.** A1's order is known only up to reflection. Two variants:

- **Oracle orientation:** the better of the two reflections, scored with ground truth. This is an upper bound on the attack.
- **Attacker's rule (workload fit):** for each orientation, compute how often each prior quantile should be touched under the known workload shape, and pick the orientation whose expected touch counts best match the observed ones (Spearman correlation). The naive rule, "the more-touched end is the fast end", is reported as a variant; it fails under the realistic workload, whose 30 and 50 km/h bands touch slow records most. Report how often each rule picks the right end (#86).

**Two priors**

- **Matched:** the same distribution that generated the data (best case for the attacker).
- **Mismatched:** a different road-type mix and skew (the realistic case, since an attacker's public statistics never fit exactly).

**Metrics, against the number of queries**

- Mean absolute error, in km/h.
- Share of records estimated within ±5 km/h and within ±10 km/h.
- **Speeding classification:** precision and recall for "speed ≥ 100 km/h". This matches the realistic workload's thresholds and is the inference that matters for privacy.

**Baseline:** an attacker with the same prior and no leakage, who guesses the prior median for every record (for error) and the prior rate for speeding (for classification). Report advantage over this baseline.

## 5. A3: per-vehicle inference (cloud)

A3 asks the privacy question that matters most for IoV: if the cloud knows a particular car was in an area at a certain time, can it tell whether that car was speeding? It is run with the n_min / k_min rule switched effectively off and on, so it measures what the rule buys.

**Scenario.** A target vehicle V was seen in RSU area R during window W, for example by a roadside camera. That fact is given to the attacker as prior knowledge. The question: did any of V's records in W exceed the posted limit of its road (50 km/h urban, 100 km/h highway)? The realistic workload includes "speed ≥ limit" threshold queries for both road types (#88).

**Attacker's worst-case extra knowledge.** The attacker is also told which indexes hold area R's records for window W. A real cloud would first have to learn this (that's A4), so this setting gives an upper bound on the attack.

**Evidence the attacker uses**

- Every query that touched those indexes, with its fetched rid sets and response sizes.
- A1's orders and A2's speed estimates for the records in those indexes.
- Whether a query touching them returned nothing. Under `live_only` that is certain evidence that no record matched; under `all_l2` it is weaker.

The attacker does not know which records are V's, since rids are random, unless the index holds only V's records.

**Area and window.** The area R is one RSU's region; W is a 5-minute window containing V's visit.

**Decision rule (stated in advance, never tuned on ground truth).**

1. **Confident negative.** If a query that the attacker identifies as a speeding query (one that touches the high end of the recovered order) touched V's index and returned an empty response, then P(V speeding) = 0. This is exact only when the query had no past time window, which the attacker cannot see, so its error rate is reported as the attacker's false confidence; it is also run on the "no past windows" variant, where it should be exact. Under `all_l2`, padding makes empty responses rarer.
2. **Otherwise,** estimate c, the number of speeding records in the index, from the fetched sets anchored at the high end of the recovered order. Let m = V's expected number of records in W (its presence duration ÷ the public report interval). Then P(V speeding) = 1 − C(n − c, m) / C(n, m), the chance that at least one of V's m records is among the c speeding ones.
3. Guess "speeding" if P > 0.5, and report P as the score.

k_min matters through the evidence. In a single-vehicle index, all n records are V's, so any c > 0 means V was certainly speeding. With more vehicles, the same c gives a lower probability. (v0.1 used A2's estimated speeding share instead; that can never beat the baseline, because quantile matching gives every index the prior's distribution.)

**Grid**

- (n_min, k_min) ∈ {(1, 1), (16, 3), (64, 5), (256, 10)}. (1, 1) is the scheme without the rule.
- Area types: busy and quiet (vehicles per RSU, as in E6), and sparse (6 vehicles on a 6 × 6 grid, Delta = 10 s, runs of about 25,000 s, so that few vehicles are present at once but different vehicles pass over time; the measured occupancy is reported) (#93), the scenario where a single vehicle can fill an index. Before attacking, report the distribution of distinct vehicles per index for every setting (#88).
- Workloads: realistic (threshold queries), uniform, and fixed width 10 km/h.
- Fetch policy `all_l2` and `live_only`.
- About 500 targets per setting: random (vehicle, area, window) triples, half of them speeding where the data allows. The data generator is not changed. Targets are sampled stratified, about half speeding and half not, with at least 200 positives per setting, drawn from longer runs or more vehicles; the natural speeding rate is reported. A "rare speeding" variant keeps the ≥ 100 km/h definition (#87, #88). Report how balanced the targets could be. Each simulation (n_min, k_min, area type, seed) is reused for every workload and fetch policy, since those only change how the PCS is queried: 40 simulations in total.

**Metrics**

- Attacker advantage: accuracy minus the baseline accuracy.
- AUC of the score.
- Rate of **confident correct inferences** (probability ≥ 0.95 and right). This is the number that maps to real harm.

**Baseline:** guessing from the prior speeding rate alone.

**Expected shape, to confirm or refute:** at (1, 1) on quiet roads, the advantage and confident inferences are high. They fall as k_min grows. If they don't, the rule doesn't work as claimed, and the paper must say so.

## 6. A6: RSU traffic analysis

The RSU never sees content, but it sees _when_ each vehicle transmits. A6 measures what timing alone reveals, including one physical side channel the encryption cannot hide: a faster car crosses the coverage area sooner.

**A6a: speed from dwell time (main result).** The RSU sees one radio session per vehicle visit, with the time of every submission. It knows its own coverage radius and the road through it. Its estimate:

- **Main (realistic attacker):** vehicles submit to the nearest RSU, so an RSU receives submissions only along its serving zone, the stretch of road closer to it than to any neighbour. From neighbouring RSUs' positions it knows that zone's length (about 500 m on this grid). Vehicles also keep polling for acks until they leave the full 300 m coverage, and those ack requests are part of the RSU's own view. Estimate speed ≈ serving-zone length ÷ time between the first and last submission, refined with the ack-request presence.
- **Naive variant:** speed ≈ 2 × radius (600 m) ÷ (last submission − first submission + one report interval). This over-estimates speeds by about 20% on this grid; report it as the weaker attacker.

Metrics:

- mean absolute error in km/h, against the vehicle's true mean speed during the visit;
- precision and recall for "speed ≥ 100 km/h" during the visit;
- both against the baseline of guessing from the prior.

This is a property of any roadside radio, not of the scheme. Report it as a measured residual risk, and list candidate mitigations as future work: random jitter on report times, dummy reports at a fixed rate, or deferring some reports to later RSUs. Do not implement them in this evaluation.

**A6b: query timing.** fetch_unsent tells an RSU exactly when a query with a window reaching the present covered its area. Report the share of all queries whose timing each RSU learns, by workload. This is a disclosure count, not an inference attack.

**A6c: linking across RSUs (collusion experiment, labelled as such).** Two neighbouring RSUs pool their views. They link a session ending at one with a session starting at the other, using two signals:

- the handover timing gap;
- the vehicle's reporting rhythm, since a vehicle reports at a fixed interval with a fixed phase.

Metrics: linking accuracy against the number of vehicles per RSU, compared with guessing at random among the sessions that start within the handover window, over at least about 500 links per setting. Because this needs collusion, which the Phase 2 spec assumes away, report it separately as a sensitivity result.

**Ground truth** for A6 comes from the simulation: the mapping from RSU sessions to vehicles, and each vehicle's true speed during each visit. It is used only for scoring.

**Caveat to report:** the simulation ties one session to one visit exactly, and uses idealised circular coverage. Real radio behaviour is noisier, which would likely weaken A6a and A6c.

## 7. Optional attacks: A4 and A5

Run these only after A1–A3 and A6 are complete and reviewed.

**A4: region identification (cloud).** The cloud groups indexes into regions using merges (a merge downloads indexes of one region together) and co-querying. It then tries to match each group to a real RSU, using public per-RSU traffic volumes as prior knowledge and each region's build rhythm as evidence. Metrics:

- grouping purity;
- the share of regions correctly matched to RSUs, against random assignment.

A4 tells us how realistic A3's worst-case assumption is.

**A5: the effect of rekeying (cloud).** Run A1 over a long simulated period, with many merges, with `rekey_payloads` off and on. Metric: Kendall's τ-b against time. With rekeying off, knowledge should carry across merges, because rids are stable. With it on, it should reset at each merge. The result shows whether rekeying is worth its measured cost of 38% slower merges.

## 8. Experiment grid, metrics and outputs

Every experiment is generated, attacked and scored by one runner, so a result can always be traced back to its inputs.

**Data and setup**

- Synthetic data first: the simulation from Phase 2 (grid of RSUs, moving vehicles, the Phase 1 speed mixture), with fixed seeds.
- The same runs repeated on the real dataset once it is chosen, using the CSV loader.
- I1 mode local and route = all (the config defaults), unless an experiment varies them. Route = all is also the conservative choice, because every index is searched on every query, giving the attacker more leakage. A1 adds route = scoped as a variant.

**Query workloads** (from `eval/workloads.py`): uniform ranges; fixed widths 1, 5, 10, 20 and 50 km/h; realistic thresholds and speed-limit bands. Query counts: 10, 30, 100, 300, 1,000, 3,000 and 10,000.

**Repetition:** 5 seeds (3 for A1/A2) per setting; report the mean and a 95% interval.

**Outputs**

- One CSV per attack (A1, A2, A3, A6, and A4/A5 if run), one row per setting and seed, with the metrics of its section plus the baseline and the advantage.
- A JSON metadata file per attack: git commit, seeds, dataset, workload, the prior knowledge granted, and runtime.
- A section per attack in `results/SUMMARY.md`, plus charts in the black-and-white report: τ-b against queries (A1); error against queries (A2); advantage and confident inferences against k_min (A3); dwell-time speed error (A6a).

**Interpretation rule:** a result is described as "the attack succeeds" or "the defence works" only against its baseline, and with its interval. Results that undercut the paper's claims are reported, not dropped.

## 9. Implementation plan

Four milestones, in the same working style as the earlier phases: each ends with tests, ruff and mypy, then stops for review.

|   |   |   |
|---|---|---|
|Milestone|Builds|Key tests|
|AT-M1 Harness and A1|`rangesse/attacks/` package; adversary-view and ground-truth loaders kept apart; the prior-knowledge object; rid-ownership step; PQ-tree and spectral seriation; scoring|Import-separation test; PQ-tree matches brute force for n ≤ 8; on noise-free interval sets, seriation recovers the exact order; ownership is perfect on the simulation|
|AT-M2 A2 and baselines|Quantile matching, both orientation variants, matched and mismatched priors, speeding classification, the no-leakage baselines|With a perfect order and the matched prior, the error is near the quantisation limit; baselines reproduce the prior's own error|
|AT-M3 A3 and A6|The A3 target sampler and decision rule over the (n_min, k_min) grid; A6a dwell-time estimator; A6b disclosure count; A6c as a labelled collusion experiment|At (1, 1) with a single vehicle per index, A3's confident-inference rate is high, as a sanity check; A6a is exact on noise-free straight-road visits|
|AT-M4 Runner and results|One command that generates traces, attacks, scores and writes CSV, JSON and SUMMARY sections; `--quick` and `--full` profiles; optional A4 and A5|A `--quick` smoke test; outputs follow the Section 8 conventions|

**Before AT-M4's `--full` run:** report its estimated runtime and wait for approval, as with the benchmarks.

## Change log

|   |   |   |
|---|---|---|
|Version|Change|Sections|
|v0.1.1|A3: new decision rule (certain negatives from empty responses; hypergeometric probability from high-end fetched sets), a 5-minute window over one RSU region, and a reduced grid with shared simulations (#70, #71, #75)|5|
|v0.1.1|A6a: realistic attacker uses neighbouring RSU positions and ack requests; the 600 m formula becomes the naive variant (#72)|2, 6|
|v0.1.1|Route = all is the main setting, scoped an A1 variant (#73); PQ-tree reflection and resolution defined per Q-node, with an oracle upper bound (#74)|3, 8|
|v0.1|First version|All|

v0.1.2: neutral P-node layout for the PQ figures and a hybrid order for A2 and A3 (#82); past windows kept, with a "no past windows" variant and dropped-set counts (#83); visible vs asked query counts. Sections 3 and 4.

v0.1.3: never-fetched records get the prior median (#85); interval-averaged quantile matching as A2's main estimator and a workload-fit orientation rule (#86); a highway-heavier layout for A3, with the original as a "rare speeding" variant (#87). Sections 4 and 5.

v0.1.4: speeding defined against the posted limit, stratified targets, and a sparse area type for A3; confident negatives with their error rate; at least about 500 links for A6c (#88–#90). Sections 5 and 6.

v0.1.5: ground truth for speeding is any record over its own road's limit, with road type recorded per report (#91); several query streams share one simulation, each exported as if asked alone, and queries no longer move the simulation clock (#92); the sparse area type redefined (#93); full runs use leakage-only traces validated field for field against the real system, with the real-crypto path the default everywhere else (#94); A1/A2 on 3 seeds with Student-t 95% intervals and checkpoints within each stream; sparse settings that build too few indexes are reported with their indexing delays instead of attacked. Sections 5, 6 and 7.

v0.1.6: A3 revised after the diagnostic. The baseline is P(speeding | road type, m) fitted on the public calibration simulation, with AUC reported beside accuracy (#95). Confident negatives are dropped: under local I1 mode no search returns empty, and with past windows the rule is unsound (#96). The attacker uses every index that ever held the area's records in W, from the cloud's own log, scores each index's own evidence, and combines over V's candidate indexes by presence overlap; an upper bound that knows V's indexes is reported beside it (#97). Section 5.