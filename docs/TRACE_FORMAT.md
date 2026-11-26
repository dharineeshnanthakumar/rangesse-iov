# Trace export formats

`python -m rangesse.eval.trace_export --out OUT ...` runs a workload against an in-process PCS
with the CS's trace switched on, and writes two separate outputs:

| Path | What it is | Who may read it |
| --- | --- | --- |
| `OUT/adversary/cs_trace.jsonl` | The CS's own trace, one JSON line per call (spec section 8) | the attack |
| `OUT/adversary/adversary_view.json` | That trace, grouped per query (format below) | the attack |
| `OUT/ground_truth/ground_truth.json` | Plaintext query ranges and each rid's speed and ts over time | scoring only |

**Never merge the two.** An attack reads only `OUT/adversary/`. Ground truth is for scoring the
attack's output afterwards, and must not reach the attack in any form. The adversary view is
built from `cs_trace.jsonl` alone, plus the query boundaries described below.
`tests/test_trace_export.py` checks that it carries nothing from the ground truth.

## Segmentation assumption

The adversary view groups the CS's calls per query. This assumes the attacker can tell where
one query ends and the next begins, which is the standard assumption in the attack literature
(Kellaris et al. 2016; Lacharité, Minaud and Paterson 2018; Grubbs et al. 2018). The exporter
runs one operation at a time, so the calls a query makes fall between its start and end. The
grouping uses those boundaries and nothing else from the PCS.

A query that made no call to the CS is invisible to it, and so is absent from the adversary
view. This happens in local mode when every index was skipped, and in either mode with scoped
routing when no index overlaps the query's time window. Ground truth records such a query with
`adversary_query: null`.

## Adversary view: `adversary_view.json`

Format `rangesse-adversary-view/1`. All byte strings are lowercase hex. Times are the CS's
receipt times, in float seconds.

| Field | Meaning |
| --- | --- |
| `format` | `rangesse-adversary-view/1` |
| `segmentation` | the assumption above, in words |
| `public_parameters` | scheme parameters an attacker is assumed to know (Kerckhoffs): `m`, `h`, `x`, `s`, `l_lbl`, `i1_mode`, `route`, `fetch_policy`, `rekey_payloads` |
| `trace_records` | number of lines in `cs_trace.jsonl` |
| `queries` | one entry per query the CS saw, in time order |
| `events` | every call outside a query, in time order |

Each entry of `queries`:

| Field | Meaning |
| --- | --- |
| `query` | 0, 1, 2, ...: position among the queries the CS saw |
| `time` | receipt time of the query's first call |
| `index_ids` | indexes searched, in order, without repeats |
| `searches` | per search call: `index_id`, `name` (`I1` or `I2`), `token`, `response_count` (values returned; the padded list length) |
| `fetched_rids` | rids requested in the query's `get_payloads` call (empty when none) |
| `missing_rids` | requested rids the CS no longer held |

Each entry of `events`: `time`, `call` (`put_payloads`, `put_dict`, `dump_dict`,
`get_payloads`, `delete_index`, `delete_payloads`, or `refused`), `index_id`, `name`,
`rids`, `missing_rids`, `count` (items sent, else items returned) and `bytes` (the same for
bytes). Uploads are `put_payloads` followed by `put_dict`. A consolidation is `dump_dict` for
each old index, then (with rekeying) `get_payloads` and `put_payloads`, then `put_dict` for the
merged index, then `delete_index` and `delete_payloads` once no query needs the old data.
Labels of uploaded entries are left out. An attacker can recompute a returned entry's label from
the token and the entry's position, so they add nothing, and they would make the file large.

## Ground truth: `ground_truth.json`

Format `rangesse-ground-truth/1`. **Scoring only.**

| Field | Meaning |
| --- | --- |
| `queries` | every query asked, in order: `lo`, `hi`, `t1`, `t2` (Unix ms, or null), `start` and `end` (PCS clock, float seconds), `results` (live records returned), `adversary_query` (its number in the adversary view, or null if invisible) |
| `records` | one interval per storage rid (below) |
| `dataset` | generator parameters and seed |
| `workload` | query workload parameters and seed |
| `config` | the full PCS configuration |
| `run` | batches, deletes and the seed of the run |

Each entry of `records` gives a storage rid's plaintext over the time the PCS used it:

| Field | Meaning |
| --- | --- |
| `rid` | the storage rid, as in the adversary view |
| `speed`, `ts` | the record's clamped speed and event time |
| `valid_from` | when the PCS assigned this rid: at insert, or at the commit of the merge that rekeyed it. The CS first sees it later, when its batch or merge is uploaded |
| `valid_to` | when the rid stopped being the record's (rekeyed or removed), or null |
| `cause` | `insert` or `rekey` |
| `replaces`, `replaced_by` | the rid before and after a rekeying, so a record can be followed across merges |
| `deleted_at` | when the DO deleted the record, or null |
| `end` | `rekeyed`, `removed` (cancelled at consolidation, or deleted while still in the open buffer) or null |

Handles never appear in either file. Dummy entries reuse real rids (spec 6.5), so every rid in
`fetched_rids` has an interval here.

## Scoring, in short

For each query the CS saw, `adversary_query` links it to its plaintext range. For each rid an
attack places in an order or assigns a value, `records` gives the true speed at the time of
that query: pick the interval whose `valid_from` <= query `start` < `valid_to` (or open).

## Phase 2 export (P2 §11)

`python -m rangesse.eval.trace_export --phase2 --out OUT [--seconds 600] [--vehicles 10]
[--grid 3] [--queries 200] [--seed N] [--i1-mode local|remote] [--route all|scoped]
[--workload uniform|realistic|fixed:R]` simulates vehicles driving through a grid of RSUs
(`rangesse.sim`, simulated time) with location queries spread over the run, and writes the
files below. With `--workload`, each query's speed range comes from that workload
(`rangesse/eval/workloads.py`); without it, from two uniform random values. Each query's
point, radius and window are random either way. The workload is named in the ground truth
only.

| Path | What it is | Who may read it |
| --- | --- | --- |
| `OUT/adversary/cloud/cs_trace.jsonl` | the cloud's own trace (format as above) | the cloud attack |
| `OUT/adversary/cloud/adversary_view.json` | that trace grouped per query (`rangesse-adversary-view/1`, as above, plus a `collusion` note) | the cloud attack |
| `OUT/adversary/rsu_<id>/rsu_trace.jsonl` | RSU `<id>`'s own trace, one JSON line per event | that RSU's attack |
| `OUT/adversary/rsu_<id>/adversary_view.json` | that trace alone, as a view (below) | that RSU's attack |
| `OUT/ground_truth/ground_truth.json` | plaintext of everything (`rangesse-ground-truth/2`, below) | scoring only |

**No collusion.** Phase 2 assumes RSUs and the cloud do not collude, so each folder under
`OUT/adversary/` is a separate adversary. Never merge files from `adversary/cloud` with files
from `adversary/rsu_*`, or two RSUs' files with each other, except in an experiment explicitly
labelled as a collusion experiment. Each view says so in its `collusion` field.
`tests/test_trace_export_p2.py` checks that no adversary file holds another adversary's data or
any ground truth.

The cloud's segmentation by query works as in Phase 1. The exporter gives each query its own
instant on the simulated clock, so no flush or build falls inside a query's segment.

### RSU trace and view

An RSU's trace has the fields of `rangesse/rsu/trace.py`, always in this order:

| Field | Meaning |
| --- | --- |
| `time` | the RSU's clock, float seconds (simulated time in an export) |
| `event` | `submit`, `ack_request`, `flush_sent`, `flush_acked`, `flush_failed`, `fetch_unsent` |
| `status` | submit: `stored`, `duplicate` or `rejected`; fetch_unsent: `ok` or `unauthorized`; else null |
| `session` | the radio session of a vehicle-side call (a random id per vehicle per RSU visit), else null |
| `digests` | hex SHA-256 digests of the envelopes (submit, flush, fetch) or acks (flush_acked, ack_request) involved |
| `flush_id` | hex, for flush events |
| `attempt` | 1 for a flush's first sending, then 2, 3, ... for retries |
| `count` | envelopes sent, returned or stored |
| `acks` | acks received with a flush answer (one per envelope: real or dummy) |
| `found` | ack_request: whether an ack was there |
| `bytes` | bytes received (submit) or sent (flush, fetch) |

`adversary_view.json` (`rangesse-rsu-adversary-view/1`) has `rsu_id`, `public_parameters`
(T, n_flush, flush_timeout, ack_retention, the envelope and ack sizes), `trace_records`,
`event_counts` (per event) and `events`, which is the trace itself. Nothing else goes in: an
RSU's view is built from its own trace only.

### Ground truth, Phase 2

Format `rangesse-ground-truth/2`. **Scoring only.** It extends the Phase 1 ground truth:

| Field | Meaning |
| --- | --- |
| `queries` | every query: `lo`, `hi`, `t1`, `t2`, the point `lat`, `lon` and radius `r_m`, `rsus_selected` (S), `regions` (R), `rsus_read` (whether the window reached the present, so every RSU in S was read), `start`, `end`, `results`, `adversary_query` (its number in the cloud view, or null) |
| `records` | one interval per storage rid, as in Phase 1, plus `vid` (hex), `seq`, `rsu_id` (the forwarding RSU) and `region_id` for each inserted record |
| `indexes` | every index the cloud held: `index_id`, `region_id`, `level`, `n`, `rids` (the storage rids of the records it holds, captured at the commit that created it, so an index built and merged within one simulation step is listed too), `first_seen`, `gone` (simulated seconds) |
| `envelopes` | every envelope a vehicle submitted, by digest: `vid`, `seq`, `type` (`RECORD` or `DELETE`), `rsu_id`. This links RSU traces to records |
| `rsus` | each RSU's `rsu_id`, position, coverage and `region_id` |
| `reports` | each report: `vid`, `seq`, `ts`, `speed`, position, `first_rsu` |
| `config`, `run` | the configuration, and the simulation's length, queries, workload name, seed, fleet and grid |
| `workload` | the query workload's parameters and seed, or null for random ranges |

The cloud learns which indexes share a region from merges, and which regions a query touches;
`indexes[].region_id` and `queries[].regions` are the truth for scoring that.
