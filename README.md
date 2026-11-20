# rangesse

Research prototype of a dynamic, range-searchable encrypted store
(Logarithmic-SRC-i1 per batch + log-structured merging). Protocol: [`docs/SPEC.md`](docs/SPEC.md).
Open spec questions: [`QUESTIONS.md`](QUESTIONS.md).

Status: **M7** (config, crypto, encodings, TDAG, encrypted dictionary, storage backends and the
trace, batch index, PCS core with consolidation and crash recovery, HTTP services, scheduler and
clients, data generator, evaluation harness and trace export). Attacks are a separate task.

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
The committed full results ran with three suspends; see `results/RUN_NOTES.md`.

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
