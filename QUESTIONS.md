# Spec questions

Each entry: the question, and the reading the code follows. Code locations are marked
`# SPEC-QUESTION: <n>`. Entries 1–40 were reviewed and accepted (#10 and #19 with changes); entries without
a resolved mark are still open and follow the conservative reading until answered.

1. **[Resolved]** **Which spec?** The repo root holds `Protocol Specification ... (v0.2).md` (edge/vehicle/TP design);
   `docs/SPEC.md` is v0.1 "Phase 1". *Resolution:* `docs/SPEC.md` is authoritative; the root file is ignored.
   (The v0.2 file has since moved to `docs/archive/`.)
2. **[Resolved]** **Payload byte layout (§5).** No widths for `len(data)` or for `a` inside the payload; the `P - 32`
   data cap suggests a 32-byte header. *Resolution:* `vid(8) ‖ ts(int64,8) ‖ a(uint16,2) ‖ len(uint32,4) ‖
   reserved zeros(10)`, then data, then zero padding to P. Decoding rejects non-zero reserved/padding bytes.
   (`rangesse/encoding.py`)
3. **[Resolved]** **HKDF salt / info encoding (§4).** *Resolution:* salt = None (RFC 5869 zero salt), L = 32, info = ASCII
   label ‖ raw 16-byte id; all integers big-endian, node starts and I1 positions unsigned. (`rangesse/crypto.py`)
4. **[Resolved]** **Passphrase sealing of master keys (§4).** HKDF is not a password KDF. *Resolution:* scrypt
   (n=2^15, r=8, p=1, from `cryptography`) + AES-256-GCM, file = `RSMK1 ‖ salt ‖ nonce ‖ ct`.
5. **[Resolved]** **Payload re-encryption on crash retry (§4 vs test 8).** *Resolution:* the payload ciphertext is
   persisted at the PCS before upload; a retried build re-uploads identical bytes, never re-seals. (M5)
6. **[Resolved]** **Rekey deletes old payloads before the manifest switch (§7.5 step 5 vs §11).** *Resolution:* old-rid
   payloads are deleted in step 8, directory rid changes happen in the step-7 transaction. (M5)
7. **[Resolved]** **Deleting old indexes while older snapshots are in use (§7.5 steps 7–8).** *Resolution:* CS deletion of
   old indexes and purge sets is deferred until no query holds a snapshot that references them. (M5)
   *Addition (requested for M5):* a snapshot holds cleanup back for at most `snapshot_timeout_s` (config, default
   60 s). A query that runs past it raises `SnapshotExpired` instead of returning a partial result. Cleanup runs
   after every build and merge, at startup, and on `collect_garbage()`; in M6 the scheduler will also call it, so
   a deletion held back by a long query is not left waiting for the next build. (`rangesse/pcs/core.py`)
8. **[Resolved]** **Delete of a record in the closing buffer (§7.2 step 2 vs §7.3).** *Resolution:* directory location
   distinguishes `open` / `closing`; a delete hitting `closing` writes a tombstone as for an indexed record. (M4)
9. **[Resolved]** **Delete racing a merge with rekey.** *Resolution:* deletes and build/merge commits share a maintenance
   lock. (M4/M5)
10. **[Resolved]** **I2 dummy rid source (§6.5).** "Random real tuple" may be a DEL whose payload is absent, and a
    tombstone-only batch has nothing else. *Resolution:* the rid comes from an INS tuple of the same index whenever
    any exists; DEL tuples are used only when the index has no INS (a tombstone-only batch). A missing payload for
    a non-live rid is not an integrity error. (`rangesse/dictionary.py`; M2/M4)
11. **[Resolved]** **immediate_purge vs in-flight query (§7.2 step 4).** *Resolution:* a missing payload for a rid that is no
    longer LIVE in the directory is silently dropped; for a LIVE rid it is an integrity error. (M4)
12. **[Resolved]** **Where is clamping "recorded" (§5)?** *Resolution:* a counter in admin `stats` only.
13. **[Resolved]** **How is test 7 judged?** Small speeds collide with sizes. *Resolution:* trace key/type whitelist; search
    for workload vid bytes, data bytes and encoded tuples (raw/hex/base64); no numeric field equals a record ts
    (trace time is float seconds). (M6)
14. **[Resolved]** **Transport (§4).** TLS 1.3 + client auth is required; PCS→CS auth unspecified. *Resolution (pending your
    confirmation):* bearer tokens for DO, DU, admin and PCS→CS; TLS optional via uvicorn certs, off on localhost.
15. **[Resolved]** **Worked-example tie order (§9).** r0–r2 share a = 2, so position 2 is random. *Resolution:* the test
    asserts fetched = {rid at pos 2} ∪ {r3, r4, r5} with that rid ∈ {r0, r1, r2}. (M3)
16. **[Resolved]** **T_late / T_skew / data cap** are in §5, not the §3 table. *Resolution:* added to `Config` with §5
    defaults (`t_late_ms`, `t_skew_ms`; `max_data_len = P - 32`).
17. **[Resolved]** **Snapshot scope (§7.4).** *Resolution:* a query snapshot captures manifest + open + closing buffer
    atomically under a short lock. (M4)
18. **[Resolved]** **Second `src` candidate is never returned (§6.2).** The spec says the candidate c - 2^(k-1) "is
    only ever chosen near the right edge", but a brute-force count over every range for M = 2 to 1024 returned it
    0 times. If it contained [lo, hi], the range would fit in the aligned level-(k-1) node starting at c, which is
    checked earlier. *Resolution:* the branch is removed from `src` only (`covers` keeps both candidates), and the
    end of the loop raises `AssertionError`. Results are unchanged. (`rangesse/tdag.py`)
19. **[Resolved]** **`name` in the trace (§8).** The trace field list is (time, call, index_id, token, rids, sizes), but the CS also
    receives the dictionary name (I1 or I2) in `put_dict`, `search` and `dump_dict`, and §10 distinguishes I1 from
    I2 tokens. *Resolution for now:* the trace has a `name` field, so that it stays the full adversary view; trace
    `sizes` holds `count` and `bytes`. (`rangesse/storage/trace.py`)
    *Accepted, with an addition:* `sizes` also covers responses (`resp_count`, `resp_bytes`, `missing_count`).
    Standing rule: anything the CS receives or sends goes into the trace, without a question; a question is raised
    only if the CS sees something §10 does not list.
20. **[Resolved]** **Things the CS sees that §10 does not list.** The "Index upload" row lists index_id, entry counts and time, but
    the CS also receives each entry's label and ciphertext, in upload order. The "Payload fetch" row lists the rids
    requested, but the CS also knows which of them it no longer holds; a miss happens only under `immediate_purge`
    in Phase 1. Labels look random before a token arrives and values are AEAD ciphertext of fixed width, and neither
    can be avoided by this construction, so this looks like a gap in §10's wording rather than extra leakage. Should
    §10 list them? *Resolution for now:* behaviour unchanged, and all of it is in the trace (`labels`, `missing`;
    ciphertext by size). (`rangesse/storage/trace.py`)
    *Accepted:* no code change; §10's wording will be updated.
21. **[Resolved]** **Remote mode reveals empty indexes (§7.4 step 3.2 vs §10).** When no I1 entry matches, the PCS sends a random
    token in place of tk2. A random token matches no label, so the CS returns an empty list, while a real tk2 always
    returns at least one value. The CS can therefore tell that this index had no tuple in [lo, hi], which §10 lists
    only for local mode ("Skipped index"). The random token hides the round count, but not the outcome. This also
    affects the open item "Uniform tokens for indexes with no match" (§13), since a random token would not achieve
    it for local mode either. Should §10 list this for remote mode, or should the empty case return real entries?
    *Resolution for now:* implemented as §7.4 says; the trace shows it (`resp_count` = 0). (`rangesse/index.py`)
    *Accepted:* behaviour stays exactly as §7.4 says; §10 will state that, in both modes, the CS learns which
    indexes had no match.
22. **[Resolved]** **`immediate_purge` for a record in the closing buffer (§7.2 step 4 vs §7.3 step 3).** Under #8 such a delete
    writes a tombstone, but the payload may not be on the CS yet, so purging at delete time could run before the
    upload and leave the payload there. *Resolution for now:* the purge waits for the batch commit; a crash in between
    leaves the payload until consolidation removes it. (`rangesse/pcs/core.py`)
    *Accepted:* no code change.
23. **[Resolved]** **The CS can count deletes per batch (§7.3 vs §10).** §10's "Delete" row says the CS learns nothing at delete
    time, and it lists the two counts separately: new records in the payload upload, and I2 entries in the index
    upload. But the padded I2 entry count depends only on n and rises strictly with it (checked for x = 2 up to
    n = 2048), so the CS recovers n exactly. n minus the new records is the number of tombstones in that batch, at the
    next build. A tombstone-only batch is plain to see: an index upload with no payload upload. *Resolution for now:*
    implemented as §7.3 says. (`rangesse/pcs/core.py`)
    *Accepted:* no code change; §10 will state that the CS learns the number of tombstones per batch.
24. **[Resolved]** **When a cancelled record leaves the directory (§7.5 step 3 vs step 7).** Step 3 says to remove the directory
    entry of a cancelled record, but step 7 is the atomic update. Removing it at step 3 means a crash before step 7
    leaves the old indexes in the manifest with records the directory no longer knows. *Resolution for now:* the
    removal happens inside the step-7 transaction, as for #6. (`rangesse/pcs/state.py`)
25. **[Resolved]** **How the DO deletes a rekeyed record (§7.2 vs §7.5 step 5).** The DO deletes by the rid it was given at
    insert, but with `rekey_payloads` on, step 5 gives the record a new rid and nothing tells the DO. As written,
    every rekeyed record can no longer be deleted: its original rid is unknown to the directory. *Resolution for
    now:* the PCS keeps a private alias table, from the rid the DO was given to the current rid, updated in the
    step-7 transaction and cleaned when the record is cancelled. `delete` resolves through it. Nothing changes on
    the CS. (`rangesse/pcs/state.py`)
    *Accepted, and changed:* instead of a separate table, the record directory is keyed by the rid the DO was
    given (its handle, which never changes) and stores the current storage rid as a field. Rekeying updates that
    field in the step-7 transaction; `delete` looks the handle up. (`rangesse/pcs/state.py`)
26. **[Resolved]** **Rekeying reveals deletions to the CS (§7.5 step 5 vs §10).** With `rekey_payloads` on, the merge downloads the
    payload of every LIVE survivor, and DELETE_PENDING records keep their rid and are not downloaded. The CS knows
    which rids belong to the merged indexes (from each index's payload upload), so the rids not fetched, minus the
    purge set, are records deleted whose tombstone is in another index. §10 says the CS learns nothing at delete
    time, and its consolidation row does not list this. *Resolution for now:* implemented as §7.5 says.
    (`rangesse/pcs/core.py`)
    *Accepted:* no code change.
27. **[Resolved]** **Orphans the PCS never logged (§8 vs recovery).** Recovery should delete any index on the CS that the manifest
    does not reference. The storage API of §8 has no call that lists indexes, so the PCS finds orphans through its
    own log: every index_id is recorded before its upload, so every orphan a crash or failed upload can leave is
    found. An index that reaches the CS without that log entry (planted there, or from a lost PCS database)
    cannot be found. Should §8 gain an eighth call that lists index_ids? *Resolution for now:* seven calls, as §8
    says; the direct test for a planted index is marked as an expected failure until this is decided.
    (`rangesse/pcs/core.py`, `tests/test_recovery.py`)
    *Accepted:* no eighth call. A planted index or a lost PCS database is outside the threat model (spec 7.6). The
    planted-index test is removed; the logged-orphan test stays; the README lists the limitation.
28. **[Resolved]** **What `force_consolidate` forces (§8 admin).** §8 lists `force_consolidate` but does not say whether it ignores
    the threshold of s indexes per level. *Resolution for now:* it runs consolidation (§7.5) immediately, with the
    same threshold: it merges only levels that hold s indexes. `scripts/run_local.sh` sets s = 3 so the services
    demo has something to merge after its two batches and one tombstone batch. (`rangesse/pcs/server.py`)
    *Accepted:* `force_consolidate` stays the normal merge (spec 8).

## Code against spec v0.1.1 (checked after M6)

Each entry is a place where the code does not match the spec as it now reads. No code was changed; each
needs a decision: change the code, or change the spec. Ordered by how much they matter.

29. **[Resolved]** **A handle is the storage rid (§1, §5 tuple, §7.1 step 2, §10 payload upload, §11).** The spec gives each record
    two independent random ids: a handle for the DO and a storage rid for the CS, and says handles never leave the
    PCS-to-DO channel and that storage rids are unlinked to handles. The code draws one value and uses it as both:
    `PCS.insert_many` returns the storage rid as the handle, and the directory row is `(handle = rid, rid)`. A
    check with 5,000 records found all 5,000 handles stored on the CS as payload rids. Rekeying changes the storage
    rid later, but only for LIVE records and only with `rekey_payloads` on. (`rangesse/pcs/core.py`
    `insert_many`, `rangesse/pcs/state.py` `add_records`)
    *Fixed in code:* the handle and the storage rid are drawn independently at insert; `delete` looks the handle up. `tests/test_handles.py` checks that no handle appears in anything the CS stores or traces, and test 7 now also scans the CS database file.
30. **[Resolved]** **The admin listener has no bearer token (§4 transport).** §4 says DO, DU and admin authenticate to the PCS with
    a bearer token. The admin endpoints check only that the client address is loopback, with no token. (§8 says
    admin is local only, which the code does.) (`rangesse/pcs/server.py` `create_admin_app`)
    *Fixed in code:* every admin request needs a loopback address and the admin bearer token (`--admin-token-file`; the server keeps only its hash).
31. **[Resolved]** **No TLS (§4 transport).** §4 allows running without TLS on localhost only; any other deployment must use TLS
    1.3. Neither server has a TLS option, and both accept `--host` set to a non-loopback address and then serve
    plain HTTP. The HTTP client would use TLS for an `https://` URL, but nothing can serve one.
    (`rangesse/pcs/server.py`, `rangesse/cloud/server.py`, `scripts/run_local.sh`)
    *Fixed in code:* both servers take `--tls-cert` and `--tls-key` and then accept TLS 1.3 only. Without TLS they refuse a non-loopback address unless `--insecure` is given, and they check this before opening anything. The PCS verifies the CS with `--cs-ca-file`; the clients take `verify`.
32. **[Resolved]** **No `collect_garbage` admin endpoint (§8).** §8 lists `collect_garbage` among the admin calls. The code has
    `PCS.collect_garbage()` and the scheduler runs it every Delta, but the admin listener has no endpoint for it.
    (`rangesse/pcs/server.py`)
    *Fixed in code:* `POST /admin/collect_garbage`.
33. **[Resolved]** **The DO API says rid where §8 says handle.** `/do/insert` and `/do/insert_many` return fields named `rid` and
    `rids`, `/do/delete` takes `rid`, and `DOClient` uses the same names. The values are handles in the §8 sense
    (but see #29). (`rangesse/pcs/server.py`, `rangesse/clients/do_client.py`)
    *Fixed in code:* the fields are `handle` and `handles`, in the API and in `DOClient`.
34. **[Resolved]** **The directory is larger than §2 says.** §2 gives about 60 bytes per record. Measured on 5,000 records: about
    97 bytes per record for the table, and about 202 with its two indexes (on `location`, and the unique index on
    `rid`). The location is stored as 32 hex characters and the state as text. This matters for the storage
    metrics of §12. (`rangesse/pcs/state.py`)
    *Resolved by a spec change:* no code change.
35. **[Resolved]** **Spec-internal: §12 test 8 still asks for the planted-index test.** §12 test 8 ends with "an index planted on
    the CS that the manifest does not reference is deleted", which contradicts §7.6 and the decision on #27. The
    test was removed as decided; §12 needs the matching edit.
    *Resolved by a spec change:* no code change.
36. **[Resolved]** **Order of steps in a build (§7.3 steps 2 and 3).** §7.3 draws and logs the index_id at step 2, before the
    payload upload. The code draws it inside `build_index` after the payload upload (a label collision draws a new
    one there), and logs it just before the index upload. §11 ("log every index_id before its upload starts") is
    met, and recovery behaves the same: with the spec's order, a crash after the payload upload would leave a
    logged index_id that was never uploaded, which recovery deletes harmlessly. (`rangesse/pcs/core.py`
    `build_batch`)
    *Resolved by a spec change:* no code change.
37. **[Resolved]** **Crash during immediate_purge (§7.2 step 4).** For a record deleted while closing, §7.2 says a crash between
    the commit and the purge leaves the payload until consolidation. The code queues that purge in the commit
    transaction, so recovery completes it at the next start: earlier than the spec says. For a record that was
    already indexed, the code purges directly, outside any queue; a crash after the tombstone commits but before
    the purge leaves the payload until consolidation, a case §7.2 does not mention. (`rangesse/pcs/core.py`
    `delete`, `build_batch`)
    *Resolved by a spec change:* no code change.
38. **[Resolved]** **Unused rekeyed payloads are purged (§7.5 steps 5 and 8, §10).** If a merge fails after rekeying and a record
    is deleted before the retry, the record keeps its old rid, and the new-rid payload uploaded by the failed
    attempt is never used. The code adds such rids to the purge set. §7.5 does not mention them, and §10 does not
    list that the CS then sees uploaded payloads purged without ever being fetched, which shows that a merge was
    retried. (`rangesse/pcs/core.py` `_merge`)
    *Resolved by a spec change:* no code change.
39. **[Resolved]** **Missing payloads outside immediate_purge (§10 payload fetch).** §10 says the CS can see a requested payload
    missing only under `immediate_purge`. It can also happen when a query runs past `snapshot_timeout_s` and the
    old indexes' purge runs before its fetch: the query then fails with `SnapshotExpired`, but the CS has already
    seen the fetch with missing rids. (`rangesse/pcs/core.py` `query`, `collect_garbage`)
    *Resolved by a spec change:* no code change.

## Code against spec v0.1.1 (replaced before M7)

40. **[Resolved]** **Is an interrupted closing-buffer purge retried (§7.2 step 4)?** §7.2 step 4 now says that a purge interrupted by
    a crash "for a record in either buffer or already indexed, is not retried". For a record already indexed, that
    matches the code: `delete` asks the CS directly, outside any queue. For a record deleted while in the closing
    buffer, it does not: the code queues that purge inside the batch's commit transaction (#22), so recovery
    completes it at the next start, as #37 reported. *Resolution for now:* no code change; the code is stricter than
    the spec here. Should the spec say that the closing-buffer case is retried, or should the code stop queuing it?
    (`rangesse/pcs/core.py` `build_batch`, `rangesse/pcs/state.py` `commit_batch`)
    *Resolved by a spec change:* a purge queued in a batch commit is retried; one interrupted for an already-indexed
    record is not. No code change.


## Phase 2 (spec `docs/SPEC_PHASE2.md` v0.1, "P2 §x"; "P1 §x" is `docs/SPEC.md`)

42. **[Resolved]** **Records in transit are lost from queries (P2 §8 steps 3 and 4).** The spec takes the snapshot and then
    calls fetch_unsent. A flush ingested between the two is in neither: it is missing from the snapshot and the RSU
    has already deleted it. *Resolution:* call fetch_unsent first, then take the snapshot. An envelope missing from
    the fetch was acknowledged before it, so it was durable before the snapshot. (`rangesse/pcs/query.py`)
43. **[Resolved]** **Unsent copies can bring back deleted or rejected records (P2 §8 step 7).** A record ingested through
    RSU2 and later deleted can reappear from a copy RSU1 still holds: that copy has no rid, so delete-wins does not
    apply. The same holds for a REJECTED record. *Resolution:* drop every unsent candidate whose (vid, seq) is in the
    chain table at snapshot time. For the test-9 oracle, a record's RSU is the one that forwarded the copy that was
    ingested. (`rangesse/pcs/query.py`)
44. **[Resolved]** **Unsent DELETEs and the query filters (P2 §8 step 6).** A DELETE has no speed, and its ts is the
    request time, so the a and ts filters would always discard it. *Resolution:* the filters apply to unsent RECORDs
    only; unsent DELETEs always take part in the combine step. (`rangesse/pcs/query.py`)
45. **[Resolved]** **Duplicate of a rejected record (P2 §7.2 step 5).** "Re-send the stored ack with status DUPLICATE"
    would tell a vehicle that a REJECTED record was ingested. *Resolution:* DUPLICATE with the original handle only
    when the stored result is ACCEPTED; otherwise the stored status (REJECTED, DELETED or DELETE_REFUSED) and handle,
    re-encrypted under the new copy's k_ack. (`rangesse/pcs/ingest.py`)
46. **[Resolved]** **Which rejections enter the chain table (P2 §7.2 step 9).** Step 3 runs before the duplicate check;
    an EQUIVOCATION must not overwrite the stored hash; recording a GAP_TOO_LARGE rejection would let the next
    envelope chain cleanly and silence the missing seqs. *Resolution:* a step-3 rejection is recorded only if
    (vid, seq) is new; nothing is ever overwritten; GAP_TOO_LARGE is not recorded (fails closed). Recovery path: admin
    `reset_vehicle_chain(vid, next_seq)` sets the vehicle's expected next seq, closes its open gaps and expectations,
    and writes an alarm entry recording the reset. (`rangesse/pcs/ingest.py`, `rangesse/pcs/server.py`)
47. **[Resolved]** **Batching could stall forever (P2 §7.3).** With chunk = the oldest min(B_max, all) tuples, a region whose
    oldest tuples come from fewer than k_min vids never builds, and its buffer grows past B_max. *Resolution (spec
    rule replaced):* chunk = the shortest oldest prefix of the region's staging buffer with at least n_min tuples and
    at least k_min distinct vids (a tombstone counts as its record's vid). Build it when such a prefix exists and
    either Delta has passed since the region's last build (or since its first staged tuple, if it never built) or the
    buffer holds at least B_max tuples. B_max is a soft cap: a qualifying prefix longer than B_max is built whole. If
    the buffer passes B_max with no qualifying prefix, raise `STAGING_OVERFLOW` once per region until it clears.
    force_batch, the B_max trigger and every other path use this rule. Property tests: one vehicle flooding a region
    never produces an index, and the region builds as soon as enough other vehicles arrive.
    (`rangesse/pcs/batching.py`)
48. **[Resolved]** **`direct_ingest` (P2 §10).** DO inserts need a region and have no seq. *Resolution:* they go to one
    reserved region with no RSU; their seq is NULL, so (vid, seq) stays unique. The Phase 1 tests run with
    `direct_ingest=True, n_min=k_min=1`, since the worked example builds a 6-record index. (`rangesse/pcs/core.py`)
49. **[Resolved]** **RSU rule 3 wording, and overlapping flushes (P2 §6).** *Resolution:* the envelopes of a flush are
    deleted as soon as it is acknowledged; its acks are kept for ack_retention. At most one unacknowledged flush is
    outstanding; envelopes arriving meanwhile wait for the next one. (`rangesse/rsu/`)
50. **[Resolved]** **Test 12 and the "withhold from fetch_unsent" fault.** The PCS cannot detect it at query time; the
    envelopes are still flushed later. *Resolution:* test 12 checks that they are eventually ingested; the query-time
    omission is undetectable and is documented as such. (`tests/`)
51. **[Resolved]** **Radio session ids and rate limiting (P2 §6, §10).** No rate-limit parameters are given.
    *Resolution:* no rate limiter. In simulation the session id is a random value per vehicle per RSU visit, carried
    in a request header and never derived from the vid. (`rangesse/rsu/server.py`, `rangesse/sim/`)
52. **[Resolved]** **record_hash input and the DELETE format (P2 §5.1, §7.2 step 3).** *Resolution:* record_hash covers
    the full 992-byte data field (padding included; padding must be zero anyway). A DELETE must have data_len = 16 and
    speed = 0; otherwise the format check fails and the ack is REJECTED. (`rangesse/envelope.py`)
53. **[Resolved]** **Flush identity and the chain table's RSU (P2 §7.1, §7.2).** *Resolution:* flush idempotency is keyed on
    (rsu_id, flush_id). A flush whose body rsu_id differs from the RSU its token belongs to is rejected whole. The
    chain table also stores the forwarding rsu_id, which GAP_TIMEOUT reports. (`rangesse/pcs/ingest.py`)
54. **[Resolved]** **Key file, RSU-side token and config checks (P2 §4, §10).** *Resolution:* the HPKE private key is sealed
    in its own file, in the RSMK1 format with magic `RSHK1`. Each RSU is given the PCS's fetch token in its own
    config. Config is refused if B_max < n_min or k_min > n_min. (`rangesse/crypto.py`, `rangesse/config.py`)
55. **[Resolved]** **Parallel builds (P2 §13.3 E8).** E8 needs per-region builds in parallel. *Resolution:* each region has
    its own closing buffer and build lock, and a `build_workers` setting (not named in the spec) sets the size of the
    build pool. (`rangesse/pcs/batching.py`, `rangesse/config.py`)
56. **[Resolved]** **The #47 chunk is the *shortest* qualifying prefix (P2 §7.3 as amended).** Taken literally, every index holds
    just enough tuples to reach n_min and k_min, whatever the buffer holds:
    - With the Phase 1 settings of #48 (n_min = k_min = 1), every build makes a one-tuple index. The Phase 1 tests
      expect a build to take the oldest min(B_max, all) tuples (worked example, "full buffer closes the batch at
      B_max", the oracle test), and Phase 1 behaviour is meant to be unchanged.
    - With the defaults (n_min = 256), a region receiving more than 256 tuples per Delta builds one ~256-tuple index
      per Delta. Its buffer then grows until it reaches B_max, after which the B_max trigger fires on every 1-second
      tick and produces many small indexes.

    *Resolution:* the chunk is the oldest min(B_max, all) tuples, extended to the shortest qualifying prefix
    when that is longer (the soft cap of #47). A region builds only if that chunk qualifies. This is the Phase 1 rule
    whenever the thresholds are met, and the #47 rule otherwise. The flood property tests of #47 hold either way.
    (`rangesse/pcs/batching.py`)
57. **[Resolved]** **What an RSU sees that P2 §11 does not list.** Under the standing rule, everything an RSU receives or sends
    is in its trace. Three things it necessarily sees go beyond §11's rows:
    - **Which envelopes were acked.** Acks name their envelope's digest (§5.2) and the RSU stores them by digest
      (§6 rule 3), so it learns *which* envelopes the PCS refused (OPEN_FAILED, AUTH_FAILED, RSU_MISMATCH: forged,
      revoked or misrouted). §11 lists only "how many acks came back".
    - **Failed flushes.** It sees when the PCS is unreachable or refuses a flush (event `flush_failed`), and so
      learns the PCS's availability.
    - **Identical resubmissions.** A submission with a digest it already holds is the same copy sent again (same
      k_ack), so the RSU sees a vehicle retransmitting. §11 lists arrivals and sessions, not repeats.

    *Resolution:*
    - Refusals are hidden. Every envelope in a flush that gets no real ack (OPEN_FAILED, AUTH_FAILED, RSU_MISMATCH)
      gets a dummy ack: its digest followed by 61 random bytes. So every envelope gets exactly one 93-byte ack, and
      the RSU cannot check anything that would tell a dummy from a real ack. On the vehicle, an ack that fails to
      decrypt counts as no ack.
    - New setting `max_resends` (default 3): the number of resends after the first copy. Once the last allowed
      copy has gone unacked for A, the vehicle stops and reports the envelope as undelivered. Its seq stays used,
      so the PCS sees the gap.
    - Failed flushes and identical resubmissions stay traced (`flush_failed`, `submit.status = duplicate`); §11
      will list them.

    (`rangesse/envelope.py` `dummy_ack`, `rangesse/vehicle/client.py`, `rangesse/config.py`; the PCS sends
    dummy acks from P2-M3, `rangesse/pcs/ingest.py`)
58. **[Resolved]** **What does force_batch force (P2 §7.3: "force_batch ... use[s] this same rule")?** If force_batch also
    waited for Delta it would force nothing, and the Phase 1 tests and the scheduler-less admin path could never
    build. *Reading for now:* a forced build (admin force_batch, Phase 1 `build_batch()`) skips only the timing
    condition (Delta or B_max). The chunk must still qualify; no path builds one that does not.
    (`rangesse/pcs/batching.py` `decide`, `rangesse/pcs/core.py` `build_all`)
    *Resolution:* accepted as read; spec v0.1.3 §7.3.
59. **[Resolved]** **Merges can break the n_min / k_min invariant (P2 §7.3 invariant vs §7.4).** A merge drops cancelled
    INS/DEL pairs, so s qualifying indexes can merge into one with fewer than n_min tuples or k_min vids, and §7.3
    says every index on the cloud qualifies. *Reading for now:*
    - The PCS checks the survivors before rekeying or uploading anything.
    - If they do not qualify, nothing is merged: the old indexes stay, a `MERGE_DEFERRED` alarm is logged, and
      that (region, level) is blocked.
    - When the level gains another index, all of its indexes are merged together.

    Leakage: the CS has already downloaded the s indexes, so it sees a merge download with no upload. That is a
    new row for P1 §10's consolidation entry: it tells the CS that many of those records were deleted.
    Alternatives: merge anyway, accepting smaller merged indexes (their records were uploaded in qualifying
    batches); or decide from the directory before downloading, which would need the tombstones' locations.
    (`rangesse/pcs/core.py` `_merge`, `_pick_merge`)
    *Resolution (replaces the deferral above, which was removed):* cancellation is optional (spec v0.1.3 §7.4).
    After P1 §7.5 step 4, if the survivors would not qualify, nothing is cancelled in that merge. Every INS/DEL
    pair is kept in the merged index, the purge set is empty, and the merge goes ahead as usual. Delete-wins
    hides those records, and the cloud sees an ordinary merge: a download followed by an upload. A later merge
    whose survivors qualify cancels and purges them. If nothing survives at all, nothing is built, as in Phase 1
    (P1 §7.5 step 6), so no index reaches the cloud. `MERGE_DEFERRED` no longer exists. (`rangesse/pcs/core.py`
    `_merge`)
60. **[Resolved]** **Seqs below a reset point (#46 reset_vehicle_chain).** After `reset_vehicle_chain(vid, next_seq)`, an
    envelope with seq < next_seq that was never recorded arrives (for example, a late resend). *Reading for now:*
    it is acked REJECTED and not recorded; the reset point's own envelope needs no predecessor. Seqs already in
    the chain table keep their duplicate handling. (`rangesse/pcs/ingest.py`)
    *Resolution:* accepted as read; spec v0.1.3 §7.2.
61. **[Resolved]** **Small details of the M3 implementation, recorded for review.**
    - A RECORD whose data_len exceeds this deployment's max_data_len (P − 32; equal to 992 only when P = 1,024) is
      rejected in step 3, since it cannot fit a payload.
    - OPEN_FAILED and AUTH_FAILED go to a refusal log (time, kind, rsu_id, digest), separate from the alarm log.
    - Each region's Delta timer is kept in memory. After a restart it starts again at zero, so a build can come up
      to Delta late, never early.
    - Phase 1 databases are not migrated: the Phase 2 schema adds columns, so a Phase 1 `pcs.sqlite` must be
      recreated.
    - The PCS server's scheduler now ticks every second. A Phase 1 run builds every Delta as before, because the
      rule waits for Delta.

    *Resolution:* accepted as read. Each region's last-build time is also persisted in the PCS database
    (`region_build`, written in the build's commit transaction), so Delta since the last build survives a
    restart. Only a never-built region's first-staged time is kept in memory. (`rangesse/pcs/state.py`
    `commit_batch`, `rangesse/pcs/core.py`)
62. **[Resolved]** **Where does the PCS find each RSU for fetch_unsent (P2 §4, §10)?** The RSU registry holds position,
    coverage, region and a token hash, but no address, and register_rsu takes none. *Reading for now:* addresses
    are PCS configuration rather than registry content. The PCS server takes `--rsu-urls` (a JSON map from rsu_id
    to base URL) and `--rsu-fetch-token-file` (the one token the PCS presents to every RSU; #54). Location queries
    are off (501) unless both are given. The alternative is an address column in the registry, set by
    register_rsu. (`rangesse/pcs/server.py`, `rangesse/pcs/query.py` `HttpRsuFetcher`)
    *Resolution (the alternative was chosen):* the RSU registry has an address column, set by register_rsu
    (`url`, http or https). The PCS reads each RSU at that address, and `--rsu-urls` is gone. The fetch token
    stays in `--rsu-fetch-token-file`. An RSU in S without an address makes the location query answer 501. That
    holds even when the window does not reach the present, so the outcome depends only on S, as the calls do.
    (`rangesse/pcs/registry.py`, `rangesse/pcs/query.py`)
63. **[Resolved]** **Which unsent copy wins (P2 §8 step 7.4)?** Two unsent copies of one (vid, seq), read from two RSUs
    in S (a resend not yet flushed anywhere), give one row, but §8 does not say whose rsu_id it carries.
    *Reading for now:* the copy read from the lowest rsu_id (then the lowest digest), so the result is
    deterministic. The test-9 oracle uses the same rule. With an honest vehicle the copies carry the same content;
    an equivocating vehicle's copies are not detected at query time, which changes no state. (`rangesse/pcs/query.py`)
    *Resolution:* accepted as is.
64. **[Resolved]** **Losses in a vehicle's tail raise no alarm (P2 §7.2 gap alarms vs §13.2 test 12).** A gap opens only
    when a later seq arrives. If a faulty RSU drops a vehicle's last records and nothing later from that vehicle
    reaches the PCS, the loss is neither recovered nor alarmed. The vehicle itself reports them undelivered after
    max_resends. In simulation this happens when a slow vehicle spends the end of a run inside a dropping RSU's
    exclusive coverage. With resends on (the default), every drop in the test runs was recovered through other
    RSUs. *Reading for now:* test 12 checks that every loss is either recovered or alarmed within G, except losses
    with no later ingested seq from the same vehicle, which it counts separately. Options to close it: a vehicle
    heartbeat, or an alarm when a vehicle falls silent for longer than G. Both are new features, so not added.
    (`tests/test_sim.py`)
    *Resolution:* no new feature. The spec will state that a vehicle's last records lost by an RSU are detected
    when that vehicle next transmits. Test 12 keeps counting tail losses separately.

65. **[Resolved]** **What runs in parallel with build_workers > 1 (P2 §7.3, #55)?** The spec says "up to build_workers
    regions may build at the same time; each region has its own closing buffer and build lock". Since b443b16, only
    the dictionary build (P1 §6.4) runs in parallel, in worker processes. For all candidate regions, one
    `build_all` pass first chooses chunks and seals and uploads payloads in the main process, one region at a
    time. It then builds the dictionaries in the pool, then uploads dictionaries and commits one region at a
    time. It holds every candidate region's lock, taken in region-id order, for the whole pass. Each region still
    has its own closing buffer and lock, and no build ever mixes regions. *Reading for now:* the code is right,
    and the spec sentence should say that up to build_workers regions' dictionaries are built at once, while
    chunk selection, uploads and commits stay in one process. No code change. (`rangesse/pcs/core.py`
    `_build_regions`)
    *Resolution:* accepted as proposed; spec v0.1.6 §7.3 says so.
66. **[Resolved]** **The RSU trace has a sixth event, flush_failed (P2 §6, §11, #57).** §6 lists five trace events
    (submit, ack_request, flush_sent, flush_acked, fetch_unsent). Since #57 the RSU also writes `flush_failed`
    when the PCS is unreachable or refuses a flush. §11 lists that observation, so it is not new leakage, but §6's
    event list does not include it. *Reading for now:* keep the event and add it to §6's list. No code change.
    (`rangesse/rsu/trace.py` `EVENTS`, `rangesse/rsu/node.py`)
    *Resolution:* accepted as proposed; spec v0.1.6 §6 lists flush_failed.
67. **[Resolved]** **One fetch token for every RSU, or one per RSU (P2 §4)?** §4 says "the PCS's own fetch token for each
    RSU is a secret and is kept in a separate token file", which can be read as one token per RSU. The code has one
    token, given by `--rsu-fetch-token-file`, which the PCS presents to every RSU. Each RSU is configured with that
    same token (#54, #62). *Reading for now:* one shared token, as #54 and #62 resolved. The spec sentence should
    say "the PCS's fetch token, which it presents to every RSU". With one token, an RSU that leaks it lets anyone
    call fetch_unsent on every RSU; per-RSU tokens would limit that to one RSU. No code change.
    (`rangesse/pcs/server.py`, `rangesse/pcs/query.py` `HttpRsuFetcher`)
    *Resolution (per-RSU tokens were chosen; spec v0.1.6 §4, §10):* register_rsu issues both of an RSU's
    tokens: its flush token (the PCS keeps the hash) and the PCS's fetch token for it. The admin call adds
    the fetch token to `--rsu-fetch-token-file`, a JSON map rsu_id -> token, rewritten atomically with
    mode 0600, and the running fetcher uses it at once. Without that file, register_rsu answers 501, since
    there is nowhere to keep the token. The RSU takes `--fetch-token-hash-file` (the SHA-256 hex only)
    and accepts only that token. Tests check that RSU 1's fetch token is refused by RSU 2 and the
    reverse. An RSU in S with no fetch token is treated like one with no address: the query answers
    501. (`rangesse/pcs/fetch_tokens.py`, `rangesse/pcs/query.py`, `rangesse/pcs/server.py`,
    `rangesse/rsu/server.py`)

### Follow-up tasks (scheduled, not open questions)

- **[Done]** **build_workers should use processes, not threads (P2 §7.3).** `PCS.build_all` ran
  region builds in a `ThreadPoolExecutor`. The GIL serialises the AES, HMAC and HKDF calls each build is made
  of, so E8 showed no gain from 2, 4 or 8 workers. *Done:* dictionary builds run in a `ProcessPoolExecutor`
  (forkserver) with build_workers processes. A worker gets the chunk's tuples, the index_id and the derived
  index keys, never a master key, and returns the encrypted dictionaries. The main process keeps chunk
  selection, payload sealing and upload, dictionary upload, manifest commits and the region locks, taken
  in region order. It draws every index_id and, in seeded test mode only, a child seed per build, in
  region order, so 1 and n workers give the same bytes (test). Without a seed, workers use the OS CSPRNG.
  (`rangesse/pcs/core.py` `_build_regions`, `rangesse/index.py` `run_build_job`)

## Attack evaluation (spec `docs/ATTACKS.md` v0.1; "A §x")

68. **[Resolved]** **The Phase 2 export has none of the A §8 query workloads.** `run_phase2` drew each query's
    range as two uniform random integers, and its radius and t2 at random. *Resolution:* the export takes a
    workload (uniform, fixed width R, realistic, from `rangesse/eval/workloads.py`) and a query count. The
    workload label goes only into the run metadata and the ground truth, never into an adversary view.
    (`rangesse/eval/trace_export.py`)
69. **[Resolved]** **Ground truth has no rid-to-index map.** Scoring ownership (A §3 step 1), the true order of
    an index, and A3's target sampler all need it. *Resolution:* ground truth lists each index's rids
    (`indexes[].rids`). Scoring only; nothing changes in the adversary views. (`rangesse/eval/trace_export.py`)
70. **[Resolved]** **A3's stated decision rule gives no advantage by construction (A §5).** Quantile matching
    gives every index the prior's distribution over its ranks, so the estimated speeding share is always
    the prior rate. *Resolution (rule replaced):* if a query the attacker identifies as a speeding query
    (one at the high end of the recovered order) touched V's index and returned an empty response,
    P = 0. Otherwise, estimate c, the speeding count in the index, from the high-end-anchored fetched sets;
    let m = V's expected records in W (presence duration / the public report interval); then
    P = 1 - C(n - c, m) / C(n, m). Guess "speeding" if P > 0.5, and report P as the score.
71. **[Resolved]** **A3's area and window are undefined.** *Resolution:* the area is one RSU region; W is 5
    minutes containing V's visit.
72. **[Resolved]** **A6a's 2 x radius path does not fit the simulation.** Vehicles submit to the nearest RSU in
    coverage, so an interior RSU sees submissions over about 500 m, not 600 m; and a session keeps polling
    for acks until it leaves coverage. *Resolution:* neighbouring RSU positions are granted as recorded prior
    knowledge, and ack requests, part of the RSU's own view, are used. The main A6a result uses the
    serving-zone chord plus ack-request presence; the 600 m formula is reported as a "naive" variant.
73. **[Resolved]** **Default route (A §8 says scoped; the config default is all).** *Resolution:* route = all is
    the main setting; scoped is an A1-only variant.
74. **[Resolved]** **"Up to reflection" for a PQ-tree.** Q-nodes reverse independently. *Resolution:* the main
    tau-b uses the tree's frontier with the better global reflection; resolution counts the pairs whose
    lowest common ancestor is a Q-node; tau-b over those pairs, with each Q-node oriented by ground truth,
    is reported as an oracle upper bound.
75. **[Resolved]** **A3's grid is too large.** *Resolution:* workloads realistic, uniform and fixed width 10;
    both fetch policies; each simulation is reused across workloads and fetch policies (40 simulations).
76. **[Resolved]** **Ownership after a build pass.** A build pass uploads every region's payloads, then every
    region's dictionaries, in the same order. *Resolution:* the attacker pairs them in order (the code is
    public) and uses the I2 entry count (which fixes n >= the payload count) to skip tombstone-only builds.
77. **[Resolved]** **Where the matched prior comes from.** *Resolution:* from an independent simulation with the
    same settings and another seed, never from the attacked run's ground truth; the mismatched prior uses
    another highway/urban mix and skew. The prior object holds a quantile table.
78. **[Resolved]** **Query counts.** *Resolution:* one 10,000-query run per seed; A1 and A2 are scored on its
    first 10, 30, ..., 10,000 queries.
79. **[Resolved]** **Expected weak spots.** Only highway segments produce speeds >= 100, so speeding is rare and
    A3 balances targets only where the data allows; report times are quantised to the 1 s simulation step
    with a 5 s interval, so A6c's rhythm signal has 5 phases. *Resolution:* reported, not tuned away.
80. **[Resolved]** **Where attack results are summarised.** *Resolution:* `bench --summarize` reads
    `results/attacks/` for the SUMMARY.md sections, and the charts go into `rangesse/eval/report.py`.
81. **[Resolved]** **Branch base.** *Resolution:* `report` merged into `main` after its tests passed; `attacks`
    branches from `main`, with docs/ATTACKS.md and the SPEC.md re-export as its first, docs-only commit.
82. **[Resolved]** **Which frontier of a PQ-tree is "the" order (A §3, A §4)?** A P-node's children are unordered, so
    a frontier lays them out arbitrarily. The Booth-Lueker templates happen to append each new group of full
    children at the end. With threshold queries the sets are nested at the high end, so that template order
    puts the most-queried records last and gives a tau-b of about 0.2 that the tree itself does not encode.
    *Reading for now:* a P-node's children are laid out by a key that carries no information (the smallest
    random rid below each child), so the PQ-tree's tau-b reflects only what its Q-nodes fix. A2 uses this
    frontier. Spectral seriation, which does use the nesting, is unaffected. (`rangesse/attacks/pqtree.py`
    `frontier`)
    *Resolution:* the neutral layout is used for A1's PQ-tree figures. A2 and A3 use a hybrid order: the
    PQ-tree's constraints, with each P-node's children arranged by their spectral-seriation position (a
    stated rule, never tuned on ground truth). A2 is reported with both the hybrid and the pure spectral
    order.
83. **[Resolved]** **live_only sets are not intervals when a query has a time window (A §3 step 2).** A §3 says that
    under live_only each set is exactly the matching records, a contiguous run. The Phase 2 export gives half
    its queries a window ending in the past, and live_only then fetches only the matches inside the window,
    which is not contiguous in the speed order. In a trial (uniform ranges, 2,000 queries) about a fifth of the
    live_only sets were dropped as contradictions. *Reading for now:* keep the export's windows, since they
    are part of the realistic workload, and report the dropped-set count. The alternative is an export option
    that leaves out past windows for A1 runs. (`rangesse/eval/trace_export.py` `run_phase2`)
    *Resolution:* past windows stay in the main setting, with dropped-set counts reported. An A1 variant
    labelled "no past windows" (a workload option only) gives an upper bound. Purge timing as read in
    AT-M1 is accepted; the simulation makes no deletes, so deletion leakage is not evaluated, and the
    results say so. Checkpoints keep counting the queries the cloud sees, and record the number of
    queries asked at each.
84. **[Resolved]** **How the hybrid order orients Q-nodes (A §4, #82).** The rule arranges each P-node's children by
    their spectral position, but a Q-node's children are fixed only up to reversing that Q-node, and each
    Q-node reverses on its own. *Reading for now:* the same stated rule orients each Q-node: it is reversed
    when its first child's mean spectral position is after its last child's. Without this the hybrid order
    would keep arbitrary Q-node orientations, which the spectral order already resolves.
    (`rangesse/attacks/pqtree.py` `frontier`)
    *Resolution:* accepted as read. Each Q-node is oriented by the same stated rule as the P-nodes; no
    code change.
85. **[Resolved]** **Where seriation places records no query fetched (A §3, A §4).** A spectral order (and so the
    hybrid order) has no evidence about a record that no fetch set contains. Appending such records at one end,
    as AT-M1 did, puts them at an extreme: after orientation they took the top ranks, so quantile matching
    gave slow records (e.g. 2 km/h, below the lowest band of the realistic workload) the highest speed
    estimates and the speeding classification scored zero. *Reading for now:* records with no evidence go
    together, in an arbitrary (rid) order, in the middle of the order, the no-information position, where
    quantile matching gives them median-like estimates. A stated rule, not tuned on ground truth.
    (`rangesse/attacks/order.py` `spectral_order`)
    *Resolution (refined):* a record no query fetched gets the prior median directly in A2, not an estimate
    from a rank (the middle placement stays for A1's orders). A1 and A2 are scored over touched records,
    those some query fetched, as the main figure, and over all records as a secondary one.
    (`rangesse/attacks/values.py`, `rangesse/attacks/score.py`)
86. **[Resolved]** **A2's estimator and orientation (A §4).** Plain quantile matching on a partly recovered order
    spreads the prior's whole range over records whose ranks are uncertain, and the "more-touched end is the
    high end" rule fails on the realistic workload, whose speed-limit bands cover the bulk of the records.
    *Resolution:* the main estimator is interval-averaged quantile matching: each record's estimate is the
    mean of the prior's quantiles over the ranks it may take, the span of its enclosing P-node block in the
    hybrid order, or its single position where the tree fixes it. Plain quantile matching on the pure
    spectral order is reported, and on the hybrid order as the "naive" variant. The main orientation rule
    is workload fit: for each orientation, the expected touch count per record under the known workload
    shape (granted as a per-speed touch profile, computed from a fresh draw of the workload's generator,
    never the attacked run's queries) is compared with the observed touch counts by Spearman correlation,
    and the better orientation is taken. "More touched = high end" stays as the naive rule; oracle agreement
    is reported for both. (`rangesse/attacks/values.py`, `rangesse/attacks/pqtree.py` `spans`,
    `rangesse/attacks/publicdata.py` `touch_profile`)
87. **[Resolved]** **Speeding is too rare in the simulation for A3 (A §5) and A2's speeding metric.** About 0.5 to
    1% of records are >= 100 km/h. *Resolution:* use a layout with enough highway rows that about 5 to 10%
    of records are >= 100 km/h, stated in the metadata, picked from the speeding rate alone (never from
    attack results); keep the current layout as a variant labelled "rare speeding". See #88.
88. **[Resolved]** **No layout reaches 5 to 10% speeding records (#87).** Measured on the 3 x 3 grid, 30 vehicles,
    1800 s, calibration seed 7001: one highway row 0.7%, two rows 1.4%, three (every row) 1.6% of records
    >= 100 km/h. Reports are made every 5 s, so speeds are weighted by time: a jammed segment
    (`segment_speed` puts a highway segment in congestion with probability 0.20 / 0.55 = 36%, at about
    3 to 5 km/h since vehicles creep at MIN_MOVE_KMH) takes minutes and yields over a hundred reports, a
    100 km/h segment three or four. Even an all-highway grid (rows and columns) would give about 3%.
    Reaching 5 to 10% needs a change to the data, not the layout, for example a lower congestion weight on
    highways or a speed generator parameter. *Reading for now:* nothing changed; A3 waits for a decision.
    (`rangesse/datagen/speeds.py` `segment_speed`, `rangesse/sim/vehicles.py`)
    *Resolution:* the generator is unchanged. Speeding means exceeding the posted limit of the vehicle's road
    (50 km/h urban, 100 km/h highway); the realistic workload used by the attacks includes "speed >= limit"
    threshold queries for both road types, recorded in the metadata. A3 targets are sampled stratified,
    aiming at 50/50 with at least 200 positives per setting (longer runs or more vehicles), and the natural
    speeding rate is reported. The "rare speeding" variant keeps >= 100 km/h. A new A3 area type "sparse"
    (at most 2 vehicles present per region, Delta = 10 s); the distribution of distinct vehicles per index
    is reported for every (n_min, k_min) and area type before attacking. "Certain negatives" are renamed
    "confident negatives", with their error rate, and are also run without past windows. A6c runs are
    sized for about 500 links per setting.

89. **[Resolved]** **A3's mechanics, which A §5 leaves open (#70, #71).** *Readings for now:*
    - **High end.** Each of V's indexes uses A1's hybrid order at the last query the cloud saw, oriented by
      A2's workload-fit rule; a fetch set is anchored at the high end when it holds that order's top
      record.
    - **Speeding query.** A query is one when any of its fetch sets, in any index, is anchored.
    - **Empty response.** The speeding query searched V's index and fetched nothing from it. In local I1
      mode with all_l2 a searched index always returns its node's list, so this arises only under
      live_only (or remote I1's random token).
    - **c, n, m.** c is the largest anchored set of each of V's indexes, summed over them; n is their
      records; m = round(presence / report interval), at least 1.
    - **Which indexes.** The worst-case indexes are those alive at the last query the cloud saw that hold
      some of the area's records for W. The evidence is those indexes' own fetch sets; sets on earlier
      versions of the same records are not carried over.
    - **Confidence.** Confident correct inferences are reported two ways: P >= 0.95 and truly speeding
      (the harm figure), and either P >= 0.95 and speeding or P <= 0.05 and not.
    - **Baseline.** 1 - (1 - p) ** m, with p the prior's speeding rate.

    *Findings from a single trial (3 x 3 grid, rare-speeding layout, live_only, realistic):*
    - At (1, 1) an index still pools many vehicles (about 480 records on average across V's indexes),
      because Delta batching and merges mix them; the rule's effect cannot show as "single-vehicle
      indexes" in this simulation.
    - Under live_only with past windows, some certain negatives are wrong (30 of 305): a speeding query
      whose window misses V's fast records fetches nothing from V's index. Accuracy came out below the
      baseline. (`rangesse/attacks/vehicle.py`, `rangesse/attacks/sampler.py`)

    *Resolution:* accepted as read; "certain negatives" renamed "confident negatives" (#88).
90. **[Resolved]** **A6's estimator details (A §6, #72).** *Readings for now:*
    - **Zone length.** On each road out of the RSU, the serving zone ends halfway to the nearest
      neighbouring RSU along that road, capped at the coverage radius. A visit's length is the mean over
      pairs of roads (about 500 m on this grid).
    - **Main estimate.** Zone length / (last - first submission + one interval). It is capped by
      (half the zone + coverage radius) / (first to last event of the session, ack requests included) when
      that presence is longer.
    - **Report interval.** Inferred by the RSU as the median gap between a session's consecutive
      submissions, not granted.
    - **Truth.** A visit's true speed is the mean reported speed of its envelopes. Jammed vehicles report
      0 to 3 km/h but move at least MIN_MOVE_KMH = 3 km/h.
    - **A6a baseline.** The baseline guesses the public speed prior's median, a statistic the RSU could
      equally have; the prior is not given to the A6 attack itself.
    - **A6c.** The handover window is 3 report intervals. Candidates are ranked by rhythm (phase of the
      first submission against the ending session's last), then by gap. Accuracy counts only sessions
      whose vehicle truly started a session at the second RSU within the window. (`rangesse/attacks/rsu.py`,
      `rangesse/attacks/score.py`)
    *Resolution:* accepted as read.
91. **[Resolved]** **Per-road speeding in A3 (#88).** *Readings for now:*
    - **Definition.** Speeding means a record's speed is over the posted limit of its road: speed > 50 on
      an urban segment, speed > 100 on a highway one. The workload's threshold queries are "speed >= x".
    - **Road type.** Ground truth gets each report's road type: the simulation's `Report` gains a `road`
      field (harness code, not the scheme).
    - **Workload.** The attacks' realistic workload, `realistic_limits`, has thresholds 50, 100, 110 and
      120 (the original 100, 110 and 120 plus the urban limit), with the same speed-limit bands.
    - **A3Prior.** `speeding_kmh` becomes the limit of the road V was first seen on in W. The new
      `road_speeding_rate` is the public share of records over that road type's limit, from an independent
      simulation, used by the baseline. The new `workload_thresholds` holds the workload's thresholds.
    - **c.** The threshold queries give nested anchored sets, so the distinct anchored set sizes, largest
      first, are matched to the thresholds, lowest first, and c is the size matched to V's limit (the last
      size when there are fewer sizes than thresholds; the largest when the workload has none).
    - **A2.** A2's speeding metric keeps A §4's ">= 100 km/h", since an A2 estimate has no road type.
    *Resolution (spec v0.1.5):* accepted. The ground truth says a target was speeding when any of its records
    in W is over its own road's limit (`sampler.py`, each record's own road), with the road type recorded per
    report.
92. **[Resolved]** **Reusing one simulation across workloads and fetch policies (#75).** *Reading for now:* the
    Phase 2 export runs several query streams over one simulation. Every stream asks its queries at the same
    instants and points, with its own ranges, fetch policy (a second PCS object over the same state and
    store) and windows. Each stream is exported on its own, and its cloud and RSU views leave out every
    other stream's query segments, so each view is what the cloud and RSUs would see had only that stream
    been asked. (`rangesse/eval/trace_export.py` `Stream`, `run_phase2`)
    *Update (#94):* queries no longer move the simulation clock. Each (PCS, stream) query gets its own
    instant inside the simulation step, and the clock is then put back. Before, each stream's query
    advanced the clock by 2 ms for good, so a run with more streams drifted.
    *Resolution (spec v0.1.5):* accepted, with the update.
93. **[Resolved]** **What "sparse" means in practice (#88).** With 2 vehicles in the whole simulation, k_min >= 3 can
    never be met: no index is ever built, nothing reaches the cloud, and A3 falls back to its baseline (the
    rule protects by withholding the data for ever). A sparse area must see different vehicles over time
    while few are present at once. The simulation cannot cap occupancy per region. *Proposal:* a 6 x 6 grid
    with 6 vehicles and Delta = 10 s. Measured over one hour: more than 2 vehicles present in 0.5% of
    occupied region-seconds (never more than 3), and at (16, 3) indexes are built (median 3 vehicles per
    index). The runs report this occupancy so the deviation from "at most 2" is visible.
    *Resolution (spec v0.1.5):* accepted: 6 vehicles on a 6 x 6 grid, Delta = 10 s, runs of about 25,000 s,
    the measured occupancy reported. Settings that build too few indexes there ((64, 5) and (256, 10)) are
    reported with their indexing delays and not attacked (#94).
94. **[Resolved]** **Faster attack runs and a leakage-only trace mode.** Proposed after the AT-M4 timing
    pilot and accepted on 2026-11-27, with A1/A2 on 3 seeds.
    - **Export.** The export's span lookup is built once. It was quadratic and took 82% of an A1/A2 run.
    - **Scratch on tmpfs.** The simulation's SQLite files and raw traces go to tmpfs, which removes the
      RSU and PCS fsync cost.
    - **Trace cache.** Traces are cached under `results/attacks/traces/<key>/`, gzipped, with a
      manifest. The key covers the scenario and the generating source code.
    - **Shared A3 run.** One simulation per (area type, seed) feeds a PCS per (n_min, k_min). The PCS
      instances must agree on every envelope's ack status, which is checked.
    - **A6c reuse.** A6c's 60-vehicle fleet reads the A3 main run.
    - **Process pool.** Four worker processes.
    - **A1 time cap.** A per-index cap on A1's PQ-tree reductions (120 s). The capped indexes and the
      cap are reported.
    - **Intervals.** 95% intervals are Student t over seeds. 1.96 standard errors understates the
      interval with 3 or 5 seeds.
    - **A1/A2 checkpoints.** A1/A2 also score at 5k and 15k queries and at each stream's last visible
      query.
    - **Sparse areas.** Runs are 25,000 s. At (64, 5) and (256, 10) they are reported as "too few
      indexes" and not attacked; their indexing delays and unindexed records are reported instead
      (`A3_indexing`).

    **Leakage-only mode, as implemented:**
    - **Where the swap happens.** The stand-ins replace HPKE, Ed25519 and AES-GCM inside `crypto.py`.
      They are not a codec passed to the call sites. Every caller is unchanged, so the scheme runs its
      own code paths and makes the same random draws; only the primitives' insides change.
    - **Sizes and failures.** A stand-in ciphertext is the plaintext plus a 16-byte BLAKE2b tag keyed
      with its key, so sizes are the same. A wrong key, nonce or AD still fails to open. HPKE's
      encapsulation is random, as in the real primitive.
    - **What stays real.** HMAC, HKDF and SHA-256 stay real, so tokens and labels are the real ones.
      The one-off validation of each vehicle's key at registration also stays real.
    - **Where it is used.** Only `run_phase2(mode="leakage_only")` switches the stand-ins on. A test
      checks that no other module does. `--full` uses this mode; every other path, `--quick` included,
      uses the real primitives.

    **Reproducibility changes (test mode, needed for exact comparisons):**
    - **Seeded RSUs.** With an `rng_seed`, the RSUs are seeded. fetch_unsent shuffles are seeded by
      (seed, RSU, simulated instant).
    - **Arrival order.** The RSU lists held envelopes in arrival order, not digest order. It shuffles
      every list it sends, so only the starting order changes, and that order no longer depends on
      HPKE's random keys. This changes RSU code (`rangesse/rsu/state.py`, with a column added to old
      state files).
    - **One index at a time.** The export runs each query's index searches one at a time, so their
      order in the trace is reproducible.

    **Equivalence tests** (`tests/test_trace_equivalence.py`). Every field of every view, raw trace and
    ground truth is compared, with opaque values (rids, index ids, tokens, labels, digests, sessions,
    flush ids) up to one consistent renaming:
    - leakage-only against real, for 3 seeds x 2 area types, in one run with four streams: both fetch
      policies, no past windows, and two workloads;
    - the shared run against four separate runs;
    - two seeded runs of the same scenario against each other.

    Further tests check that a leakage-only run makes no AES-GCM, HPKE or Ed25519 call, that the
    stand-ins keep their failure cases, and that the comparison finds real differences.

    **Mutation checks.** 20 mutants of the stand-ins, the mode switch, the fan-out check, the slots,
    the RSU order, the sequential searches, the cache key, the skip rule, the indexing count, the A6c
    reuse, the cap and the intervals. All are caught except two:
    - **Stand-in HPKE encapsulation all zeros.** Equivalent: an envelope's copies still differ in
      rsu_id and k_ack, so digests stay unique.
    - **Fetch shuffle seeded without the instant.** Silent at first; now caught by an added test.

    Mutating the shared code paths cannot be caught by the leakage/real comparison, because both modes
    run them. That is the point of sharing them.
    (`rangesse/crypto.py`, `rangesse/eval/trace_export.py`, `rangesse/sim/simulation.py`,
    `rangesse/rsu/state.py`, `rangesse/rsu/node.py`, `rangesse/attacks/runner.py`,
    `rangesse/attacks/cache.py`, `rangesse/attacks/order.py`)
95. **[Resolved]** **A3's baseline predicts the wrong way round (A §5, #88, #91).** The baseline is
    P = 1 - (1 - p)^m, with m = V's presence / report interval. It assumes that more records mean more
    chances to speed. In the simulation it is the other way round: a fast vehicle crosses an area in
    fewer reports.
    - **Example** (main area, (1, 1), seed 1, urban roads): short visits (m < 23) are speeding in 138 of
      236 cases; long ones in 60 of 175.
    - **Effect:** the baseline scores 0.37–0.41 on targets that are 50% speeding, below the 0.5 of always
      giving the same answer. The attack's hypergeometric score uses m the same way.
    - **Options:**
      - (a) a baseline that is constant per road type (guess the more common class);
      - (b) one fitted on the public simulation, with P(speeding | road, m) taken from the calibration run;
      - (c) leave as is, and report AUC as well as accuracy.
    - *Reading for now:* none; A3 is withheld from RESULTS.md until decided (A3_DIAGNOSTIC.md).
    (`rangesse/attacks/vehicle.py`, `rangesse/attacks/sampler.py`)
    *Resolution:* (b), a fitted baseline. It is P(a visit speeds | its road type, its m bin), taken from
    the public calibration simulation.
    - **How the visits are formed:** one vehicle's run of reports at one RSU, cut into 300 s windows.
      m = presence / report interval.
    - **Bins:** `vehicle.M_BINS`, with each bin smoothed towards the road type's overall rate.
    - **Reported:** accuracy and AUC for both the attack and the baseline.
    - **New prior field:** `A3Prior.speeding_by_m`.
    (`rangesse/attacks/publicdata.py` `speeding_by_m`, `rangesse/attacks/vehicle.py`)
96. **[Resolved]** **Confident negatives don't fit the default I1 mode (A §5, #89).** The rule needs "a speeding
    query searched V's index and fetched nothing from it". With `i1_mode = "local"`, the default, the
    client reads each index's C array and does not search an index with no records in range
    (`index.py` `query_index`), so the cloud never sees a search come back empty.
    - **Without past windows:** the rule can never fire. There are 0 confident negatives in all 180
      no-past-windows rows of the `--full` run, so the error rate is undefined, not 0.
    - **With past windows:** it fires when the matches fell outside the query's time window, which the
      attacker cannot see. About 47% of those confident negatives are wrong.
    - **What the cloud does see:** a speeding query that did *not* search an index the query had to
      cover. But the cloud would need to know the query's regions and the index's time span to use
      that, and it sees neither.
    - **Options:**
      - (a) define confident negatives only for `i1_mode = "remote"`, which searches every index (with a
        random token when nothing matches, SPEC-QUESTION 21);
      - (b) drop them under local mode;
      - (c) restate the rule as "not searched", with the knowledge it needs added to A3Prior.
    (`rangesse/attacks/vehicle.py` `_Evidence`)
    *Resolution:* (b), confident negatives are dropped.
    - **Local I1 mode:** no search returns empty, so inference from an empty response doesn't apply.
    - **Past windows:** the rule is unsound, because an empty fetch may come from the query's time
      window, which the attacker cannot see.
    - **What changes:** A3 makes no confident-negative call, and the scores have no
      confident-negative columns.
97. **[Resolved]** **Which indexes A3's worst case gives, and pooling over the area (A §5, #70, #71).** The
    sampler gives the indexes that hold the area's W records *when the attacker decides*, at the last
    query. By then those are large consolidated indexes. In sparse (1, 1), 1.2 indexes per target hold
    about 505 records, against V's ~14. The query evidence on V's small level-0 index, gathered while it
    existed, is never used. A3 then pools c and n over the whole area. Measured on cached traces (sparse
    (1, 1), no past windows, seed 1; upper bounds over 5 seeds):

    | attacker | accuracy | AUC |
    |---|---|---|
    | pipeline | 0.47 | 0.49 |
    | with the true top-end records | 0.44 | 0.46 |
    | with the true c (end indexes) | 0.50 | 0.53 |
    | with the true c, indexes ever holding the area's W records (24 per target) | 0.57 | 0.65 |
    | upper bound: knows V's indexes and each query's range and result | 0.86 | 0.93 |
    | upper bound: knows V's records too | 0.92 | 0.98 |

    So the leakage is there. The loss is in the index set and in pooling over the area, not in A1's
    orientation (the true top-end records don't help).
    - **Options:**
      - (a) give the indexes that held the area's W records at any time up to the decision, and score
        each index's own evidence rather than pooling;
      - (b) also decide per index, using the index's creation time against V's presence (public to the
        cloud);
      - (c) keep the end-of-run reading and report the upper bound beside it.
    (`rangesse/attacks/sampler.py` `sample_targets`, `rangesse/attacks/vehicle.py` `run_a3`)
    *Resolution:* (a), plus presence overlap. The attacker uses only cloud-logged information and the
    public prior. The upper bound is reported beside it as the ceiling.
    - **Indexes given:** every index that held the area's records for W at any time up to the
      decision, including those later consolidated.
    - **Each index's own evidence:** n_i is the index's records whose upload the cloud logged within
      [W start, W end + the public batching delay + two report intervals]. c_i is those of them that
      a speeding query fetched. P_i is hypergeometric with m_i = min(m, n_i).
    - **Combining:** weighted by n_i (presence overlap) over V's candidate indexes.
    - **Upper bound:** knows V's indexes and each query's range and result (scoring side,
      `sampler.upper_bound`).
    - **Reading added in implementation: how a speeding query is classified.** A1's oriented order
      gave the true high end in only 20% of indexes (sparse (1, 1)). So an index's high end is its
      most fetched record, with ties broken by the oriented order. That record is truly the fastest
      in 65%.
    - **The rest of the classification:** a query is a speeding query for V's limit when it is
      anchored at that end in most of the indexes of at least 5 records it fetched from, and its
      median anchored-set rank reaches V's limit among the thresholds. The class applies to every
      index the query fetched from, small ones included.
    - **A1 support:** A1 keeps each index's final order (`run_a1(..., final_min_records)`) so that
      consolidated indexes still have one.
    (`rangesse/attacks/vehicle.py`, `rangesse/attacks/sampler.py`, `rangesse/attacks/order.py`)
