# Range-Searchable Encryption for the Internet of Vehicles with Untrusted Edges

`rangesse` is a research prototype of dynamic range-searchable encryption for vehicle data.
Vehicles seal speed reports to a trusted private cloud server (PCS) through untrusted roadside
units (RSUs). The PCS batches them per region, builds encrypted range indexes
(Logarithmic-SRC-i1 per batch, merged log-structured) and stores them on an untrusted cloud,
which answers range queries without seeing the values. The repository has the protocol
implementation and services, a simulator, a performance benchmark (E1–E8), a leakage-based
attack evaluation (A1–A6) and a ProVerif model of the ingest protocol.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q                                               # tests

# Benchmarks E1-E8 (about 2.5 h), then the HTML report
systemd-inhibit --what=sleep:idle .venv/bin/python -m rangesse.eval.bench --full
.venv/bin/python -m rangesse.eval.report

# Attack evaluation A1-A6 (several hours; --estimate prints the plan), then its check
.venv/bin/python -m rangesse.attacks.runner --full
.venv/bin/python -m rangesse.attacks.consistency

# Formal model (needs ProVerif 2.05 on PATH, or PROVERIF=/path/to/proverif)
formal/run.sh
```

Where things are:
- **Specs and design:** [`docs/SPEC.md`](docs/SPEC.md) (protocol),
  [`docs/SPEC_PHASE2.md`](docs/SPEC_PHASE2.md) (vehicles, RSUs, k-anonymous batching),
  [`docs/ATTACKS.md`](docs/ATTACKS.md) (attack evaluation), [`docs/SECURITY.md`](docs/SECURITY.md)
  (security analysis), [`docs/TRACE_FORMAT.md`](docs/TRACE_FORMAT.md), and the decisions log
  [`QUESTIONS.md`](QUESTIONS.md).
- **Results:** [`results/SUMMARY.md`](results/SUMMARY.md) and `results/report.html` (benchmarks;
  run notes in [`results/RUN_NOTES.md`](results/RUN_NOTES.md)),
  [`results/attacks/RESULTS.md`](results/attacks/RESULTS.md) (attacks),
  [`formal/RESULTS.md`](formal/RESULTS.md) (ProVerif).

The rest of this file is the detailed reference.

## Overview

Research prototype of a dynamic, range-searchable encrypted store
(Logarithmic-SRC-i1 per batch + log-structured merging). Protocol: [`docs/SPEC.md`](docs/SPEC.md).
Open spec questions: [`QUESTIONS.md`](QUESTIONS.md).

Status: **M7** (config, crypto, encodings, TDAG, encrypted dictionary, storage backends and the
trace, batch index, PCS core with consolidation and crash recovery, HTTP services, scheduler and
clients, data generator, evaluation harness and trace export), then the attack evaluation
(`rangesse/attacks`) and the ProVerif model (`formal/`).

**Phase 2** (branch `phase2`, spec [`docs/SPEC_PHASE2.md`](docs/SPEC_PHASE2.md)): vehicles seal
records to the PCS and send them through untrusted RSUs; the PCS checks every envelope, stages
records per region and builds an index only from at least n_min tuples of at least k_min
vehicles; queries name a point and a radius. See [Phase 2](#phase-2) below.

## Evaluation

```bash
.venv/bin/python -m rangesse.eval.bench --quick            # about 3 minutes, small n
.venv/bin/python -m rangesse.eval.bench --full --estimate   # the planned work of --full
.venv/bin/python -m rangesse.eval.bench --full              # the real runs
```

Options: `--out DIR` (default `results/`), `--only E1,E3`, `--seed N` (data and queries),
`--work-dir DIR` (databases; default `DIR/tmp`). Each experiment writes `DIR/<id>.csv` and
`DIR/<id>.json` (git commit, every config, seeds, workloads, Python, CPU, backends, and the
filesystem the databases were on); `DIR/SUMMARY.md` has one short table per experiment.
`--summarize --out DIR` rebuilds `SUMMARY.md` from those files, adding `DIR/RUN_NOTES.md` if
present.

Keep the databases on real storage, not tmpfs: there SQLite's fsync is free and insert and build
times come out optimistic. `--full` runs about 2.5 hours of active time; on a laptop, stop it
from suspending: `systemd-inhibit --what=sleep:idle .venv/bin/python -m rangesse.eval.bench --full`.
The committed full results (27–28 Nov 2026) ran without suspends; see `results/RUN_NOTES.md`.

| Id | Measures |
| --- | --- |
| E1 | I2 bytes per tuple, index-to-payload ratio, PCS directory bytes per record, n = 2^10 to 2^20 |
| E2 | batch build time vs n, merge time per level, amortised ingest cost per record |
| E3 | query latency vs R, n and active indexes, split into PCS crypto, CS search and transfer; both I1 modes, both routes, SQLite in-process and HTTP on localhost |
| E4 | payloads fetched / true results, vs R, workload and skew |
| E5 | Delta vs freshness and query cost; rekey_payloads on vs off |

Data: `rangesse.datagen.speeds` (a road-type mixture with a skew parameter, documented in its
module docstring, plus a CSV loader). Query workloads: `rangesse.eval.workloads` (uniform,
fixed width R, realistic thresholds and bands around speed limits).

Trace export for the attack work (see [`docs/TRACE_FORMAT.md`](docs/TRACE_FORMAT.md)):

```bash
.venv/bin/python -m rangesse.eval.trace_export --out traces/run1 --records 2000 --queries 200 --rekey
```

It writes `traces/run1/adversary/` (the CS trace and the per-query adversary view) and
`traces/run1/ground_truth/` (for scoring only). Never merge the two.

## Services

Start the CS and the PCS on localhost (Ctrl-C stops both), then run the services demo in
another terminal:

```bash
scripts/run_local.sh
.venv/bin/python scripts/demo_services.py
```

The demo creates a DO and a DU, inserts 10,000 synthetic records in two halves and waits for the
scheduler to build a batch after each, runs five queries, deletes 200 records, forces a batch and
a consolidation, and queries again, checking every result against a plaintext copy.

`run_local.sh` keeps its files in `local/` (override with `RUN_DIR`): the CS database and trace,
the PCS database, the sealed master keys, the PCS-to-CS token and the admin token. Ports default
to 8001 (CS), 8000 (PCS) and 8002 (PCS admin, bound to 127.0.0.1); override with `CS_PORT`,
`PCS_PORT`, `ADMIN_PORT`. Any config value can be set as `RANGESSE_<NAME>`; the script defaults
to `RANGESSE_DELTA_S=10` and `RANGESSE_S=3`. Set `RANGESSE_KEY_PASSPHRASE`; without it the script
uses a fixed passphrase for local testing only.

**TLS (spec section 4).** Both servers take `--tls-cert` and `--tls-key` (PEM) and then serve TLS
1.3 only. Without them a server binds only a loopback address and refuses any other, unless it is
given `--insecure`. `run_local.sh` uses plain HTTP on 127.0.0.1. With TLS, point the PCS at the
CS's CA with `--cs-ca-file`, and pass `verify=<CA file>` to `DOClient` and `DUClient`.

| Listener | Endpoint | Who |
| --- | --- | --- |
| PCS | `POST /do/insert` (returns `handle`), `/do/insert_many` (`handles`), `/do/delete` (`handle`) | DO (bearer token, role `do`) |
| PCS | `POST /du/query` | DU (bearer token, role `du`, checked on every request) |
| PCS | `GET /health` | anyone |
| PCS admin | `POST /admin/users`, `DELETE /admin/users/{name}` | loopback and the admin token; a new user's token is shown once |
| PCS admin | `POST /admin/force_batch`, `/admin/force_consolidate`, `/admin/collect_garbage`, `GET /admin/stats` | loopback and the admin token |
| CS | `POST /payloads/{put,get,delete}`, `/dicts/{put,search,dump}`, `/indexes/delete` | the PCS only |

Bytes travel as base64 in JSON. Python clients: `rangesse.clients.do_client.DOClient` and
`rangesse.clients.du_client.DUClient`; they raise the same exceptions as the in-process PCS.
Users' tokens are stored hashed, and removing a user takes effect on their next request. The DO
keeps a handle per record for deletes; the cloud only ever sees an independent storage rid.

## Demo in one process

```bash
.venv/bin/python scripts/demo_professor.py
```

Runs the full flow in one process and saves its output to `demo/demo_output.txt`. Each run
replaces the files in `demo/`. Steps: insert, build, what the cloud stores, a query, its results
and the cloud's view of it, a delete, then a second batch and a consolidation.

## Running the PCS core

`rangesse.pcs.core.PCS` takes a `Config`, the master keys, a `PCSState` (SQLite) and a storage
backend. Call `recover()` once at startup, before serving: it deletes every index the PCS uploaded
that the manifest does not reference (see Limitations), finishes interrupted deletions, and
completes an interrupted build or merge from what was persisted. `consolidate()` merges while any level holds `s` indexes.
`collect_garbage()` deletes old indexes and purged payloads once no query snapshot needs them.

## Limitations

- Recovery deletes only orphan indexes the PCS logged before uploading; an index placed on the CS
  by anyone else, or left after the PCS database is lost, is outside the threat model (spec 7.6).

## Install and test

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
.venv/bin/ruff check rangesse tests scripts
.venv/bin/mypy --strict rangesse
```

## Configuration

`rangesse.config.load(path)` reads defaults, then a TOML file (keys at top level or under
`[rangesse]`), then `RANGESSE_<NAME>` environment variables.

| Key | Spec | Default | Meaning |
| --- | --- | --- | --- |
| `m`, `h` | §3 | 256, 8 | domain size, TDAG1 height (M = 2^h ≥ m) |
| `delta_s` | §3 | 60 | batch interval Delta, seconds |
| `b_max` | §3 | 2^20 | max tuples per batch |
| `s` | §3 | 4 | consolidation step |
| `x` | §3 | 2 | padding base |
| `p` | §3 | 1024 | payload plaintext size P |
| `l_lbl` | §3 | 16 | dictionary label length |
| `i1_mode` | §3 | `local` | `local` or `remote` |
| `route` | §3 | `all` | `all` or `scoped` |
| `fetch_policy` | §3 | `all_l2` | `all_l2` or `live_only` |
| `immediate_purge` | §3 | false | delete payload from CS at delete time |
| `rekey_payloads` | §3 | false | fresh rids at consolidation |
| `t_late_ms`, `t_skew_ms` | §5 | 24 h, 5 min | accepted ts window |
| `debug` | §11 | false | allow logging of tokens/plaintext at the PCS |
| `test_mode`, `rng_seed` | §11 | false, none | seeded RNG, refused unless `test_mode` |
| `snapshot_timeout_s` | §7.5, QUESTIONS #7 | 60 | longest a query snapshot holds back cleanup; a query past it fails |

## Phase 2

Spec: [`docs/SPEC_PHASE2.md`](docs/SPEC_PHASE2.md) ("P2 §x"; "P1 §x" is `docs/SPEC.md`).
Questions #42 onwards in [`QUESTIONS.md`](QUESTIONS.md).

| Package | What |
| --- | --- |
| `rangesse/envelope.py` | envelope layout, sealing (HPKE + Ed25519), acks and dummy acks (P2 §5) |
| `rangesse/vehicle/` | vehicle client: seq and hash chain, k_ack per copy, resends, max_resends; HTTP radio |
| `rangesse/rsu/` | RSU service: submit, get_ack, fetch_unsent, flush loop, trace (P2 §6); imports no key module |
| `rangesse/pcs/registry.py` | vehicle and RSU registries, region map, RSU addresses (P2 §4) |
| `rangesse/pcs/ingest.py` | flush handling and envelope processing, chain and gap tables, alarms (P2 §7.1, §7.2) |
| `rangesse/pcs/batching.py` | per-region batching rule with n_min and k_min (P2 §7.3) |
| `rangesse/pcs/query.py` | location-scoped queries (P2 §8) |
| `rangesse/sim/` | grid layout, moving vehicles, faulty RSUs, CSV loader, simulation, localhost cluster (P2 §13.1) |

### Running the services

The PCS needs an HPKE key (`--hpke-key`, created and sealed like the master keys on first start;
the public key is written next to it as `<file>.pub` for vehicles) and a file for the fetch tokens
it presents to RSUs (`--rsu-fetch-token-file`, a JSON map rsu_id -> token, created if missing).
Register each RSU and vehicle through the admin listener. `register_rsu` records the RSU's address
and returns two tokens: the RSU's own flush token, and the PCS's fetch token for that RSU, which
the PCS also adds to its fetch token file. The RSU is given only the fetch token's SHA-256 hex, and
accepts no other RSU's fetch token:

```bash
export RANGESSE_KEY_PASSPHRASE=...
.venv/bin/python -m rangesse.pcs.server --state pcs.sqlite --keys master_keys.sealed \
    --hpke-key hpke.sealed --rsu-fetch-token-file pcs_fetch_tokens.json \
    --cs-url http://127.0.0.1:8001 --cs-token-file cs_token --admin-token-file admin_token
curl -s -H "Authorization: Bearer $(cat admin_token)" -X POST http://127.0.0.1:8002/admin/rsus \
    -d '{"rsu_id": 1, "lat": 12.97, "lon": 77.59, "coverage_m": 300, "region_id": 1,
         "url": "http://127.0.0.1:8101"}' -H 'Content-Type: application/json' > rsu1.json
jq -r .token rsu1.json > rsu1_token
jq -j .fetch_token rsu1.json | sha256sum | cut -d' ' -f1 > rsu1_fetch_token.sha256
.venv/bin/python -m rangesse.rsu.server --rsu-id 1 --state rsu1.sqlite --trace rsu1.jsonl \
    --pcs-url http://127.0.0.1:8000 --token-file rsu1_token \
    --fetch-token-hash-file rsu1_fetch_token.sha256 \
    --port 8101
```

Other admin calls: `POST /admin/vehicles` (register_vehicle), `/admin/vehicles/revoke`,
`/admin/vehicles/delete_records` (delete_by_vid), `/admin/vehicles/reset_chain`,
`GET /admin/alarms`. A DU queries with `DUClient.query_location(lo, hi, lat, lon, r, t1, t2,
fields)`. `rangesse.sim.cluster.Cluster` does all of this on localhost (cloud, PCS and one process
per RSU) and `rangesse.sim.cluster.drive` drives vehicles through it over HTTP; see
`tests/test_cluster.py`.

### Simulation and demo

```bash
.venv/bin/python scripts/demo_phase2.py     # writes demo/demo_phase2_output.txt
```

The demo runs a 3 x 3 grid with 12 vehicles on simulated time: handovers, per-region batching,
a location query whose window reaches the present (rows from indexes, staging buffers and RSU
buffers), the RSU's and the cloud's traces side by side, and a faulty RSU raising
RSU_MISMATCH alarms. `rangesse.sim.simulation.Simulation` is the deterministic simulation the
tests use; `rangesse.sim.faults.Fault` sets an RSU to drop, delay flushes, replay, withhold from
fetch_unsent, or forward another RSU's envelopes; `rangesse.sim.loader.load` maps a CSV
(`vid, ts, lat, lon, speed`) to the nearest RSUs and `Simulation.replay` sends it.

### Phase 2 parameters

All in `Config` (TOML `[rangesse]` or `RANGESSE_*`). T and n_flush are read by RSUs, A and
max_resends by vehicles, the rest by the PCS.

| Name | Meaning | Default | Spec |
| --- | --- | --- | --- |
| `flush_interval_s` | T: an RSU flushes every T seconds | 10 | P2 §3, §6 |
| `n_flush` | ... or when this many envelopes wait | 256 | P2 §3, §6 |
| `flush_timeout_s` | an unacknowledged flush is resent after this | 30 | P2 §3, §6 |
| `ack_retention_s` | how long an RSU keeps an ack | 600 | P2 §3, §6 |
| `n_min`, `k_min` | fewest tuples and distinct vehicles in any index | 256, 10 | P2 §3, §7.3 |
| `resend_after_s` | A: a vehicle resends through another RSU after this | 30 | P2 §3, §5.1 |
| `max_resends` | resends before a record is reported undelivered | 3 | P2 §5.1 (#57) |
| `fresh_window_s` | L: RSUs are read if t2 >= now - L; unset means T + A | T + A | P2 §3, §8 |
| `gap_timeout_s` | G: a sequence gap open longer raises GAP_TIMEOUT | 600 | P2 §3, §7.2 |
| `r_max_m` | largest query radius | 2000 | P2 §3, §8 |
| `fetch_timeout_s` | how long a query waits for one RSU | 2 | P2 §3, §8 |
| `direct_ingest` | Phase 1 DO insert and location-free query (baselines) | false | P2 §10 (#48) |
| `build_workers` | regions that may build at once | 1 | P2 §7.3 (#55) |

Delta, B_max and s keep their Phase 1 meaning, per region. `rangesse.config.phase1()` is the
Phase 1 baseline (direct_ingest on, n_min = k_min = 1).

### Evaluation and traces

`python -m rangesse.eval.bench` runs E6 (freshness, staging memory, time to the first index),
E7 (location query cost vs r: indexes searched, entries returned, payloads fetched, true results
and latency per point, against the direct_ingest baseline filtered to the same RSUs) and E8
(ingest throughput vs build workers, also under E2's ingest_total definition; envelope cost)
along with E1 to E5; `--only E6,E7,E8` runs only those.
`python -m rangesse.eval.trace_export --phase2 --out OUT` exports per-RSU and cloud adversary
views and the ground truth; see [`docs/TRACE_FORMAT.md`](docs/TRACE_FORMAT.md#phase-2-export-p2-11).

