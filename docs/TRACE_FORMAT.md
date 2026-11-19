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
