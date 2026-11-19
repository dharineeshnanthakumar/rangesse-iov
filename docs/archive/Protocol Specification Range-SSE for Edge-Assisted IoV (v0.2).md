# Protocol Specification: Range-SSE for Edge-Assisted IoV (v0.2)

Baseline: Logarithmic-SRC-i1 (Demertzis et al., ACM TODS 2018) over per-batch static SSE indexes, with LSM-style consolidation. Status: v0.2, revised after design review (dynamic batching, edge relay, time-scoped routing).

## 1. Scope and design decisions

- **Scheme type.** The scheme is dynamic. Updates are collected into batches; each batch becomes a static SRC-i1 index under a fresh key, and indexes are merged periodically (the dynamization approach of Demertzis et al.). The TP also keeps the current open batch in memory and searches it itself, so new records are searchable at once.
- Single range attribute in v1 (speed, integer km/h, domain 0..255). Multi-attribute is future work.
- Each vehicle sends one envelope per record to its nearest edge. The edge stores the encrypted payload and relays the encrypted tuple to the trusted party (TP). Only the TP can build indexes, because SRC-i1 needs attribute values in the clear.
- The edge and cloud are honest-but-curious, persistent, non-colluding. They hold only ciphertext and never hold keys. The edge may also drop, delay, replay or reorder relayed tuples; the TP detects this (Section 6.1), and confidentiality does not depend on it.
- Users query the TP only. The TP is the single key holder and sits in the data path. By default a query goes only to the indexes whose time range overlaps the query window (time-scoped routing, Section 6.3).
- Forward privacy: a fresh key per batch index. Deletion: tombstone tuples, effective at consolidation; a record still in the open batch is deleted immediately. No backward privacy before consolidation.
- The oblivious edge layer is Phase 2. This spec defines the interface it plugs into (Section 9), not its construction.

## 2. Parties and state

| Party | Holds | Does |
| --- | --- | --- |
| Vehicle | Vehicle key K\_v and the keys derived from it (K\_p, K\_t) | Encrypts the payload and the tuple, sends one envelope per record to the nearest edge |
| Trusted party (TP) | Master keys, manifest, open-batch buffer | Receives relayed tuples, builds batch indexes, issues tokens, runs consolidation, decrypts results |
| Edge | Recent payloads and recent batch indexes (ciphertext), a queue of encrypted tuples | Stores payloads, relays encrypted tuples to the TP, answers tokens |
| Cloud | Consolidated indexes and older payloads (ciphertext) | Stores and answers tokens |

TP state: the **manifest** (active indexes: index\_id, tier, level, key generation, and the time range \[min ts, max ts\] of the tuples inside); the **open-batch buffer** (plaintext tuples of the current interval, bounded by Delta); the last sequence number seen per vehicle; and a short **decoy list** (oids of DEL envelopes waiting to be purged). There is no per-record state for records already indexed.

### 2.1 Architecture: only the trusted party holds keys

&#91;embedded content: architecture · 5 parties, 8 arrows\]

Vehicles talk only to the edge, and the TP is the only party that builds indexes or sees attribute values. In scoped mode a recent query uses only the edge arrows; the cloud arrows carry older indexes, results for older data, and consolidation. During consolidation the edge also sends its old indexes to the TP.

## 3. Parameters (starting values, to be tuned)

| Name | Meaning | Default |
| --- | --- | --- |
| m, h | Domain size and tree height; M = 2^h >= m | 256, 8 |
| Delta | Batch interval | 60 s (sweep 10-300 s) |
| s | Consolidation step (merge s indexes at a level) | 4 |
| W | Number of levels kept at the edge before moving to cloud | 2 |
| x | Padding base for entry lists (pad length up to a power of x) | 2 |
| P | Fixed payload size (pad before encryption) | 1 KiB |
| lambda | Security parameter | 128 bits (AES-256 keys) |
| route | Query routing mode: scoped (query only the indexes whose time range overlaps the query window) or hide (always query both tiers) | scoped |
| rho | Edge relay interval: how often the edge forwards queued encrypted tuples to the TP | 5 s |

Primitives: PRF F = HMAC-SHA256; authenticated encryption AEAD = AES-256-GCM (96-bit random nonce); KDF = HKDF-SHA256; all randomness from the OS CSPRNG.

## 4. Key hierarchy

- Vehicle key: K\_v = HKDF(MK\_veh, "vehicle" || vid). The vehicle receives K\_v at registration. The TP can re-derive it from vid. Neither edge nor cloud ever holds it.
- Payload and tuple keys: K\_p = HKDF(K\_v, "payload") encrypts the payload; K\_t = HKDF(K\_v, "tuple") encrypts the tuple. Separate keys keep the two uses apart.
- Batch key: K\_b = HKDF(MK\_idx, "batch" || b || gen), where b is the batch or merged-index id and gen is the key generation (incremented at every consolidation).
- Subkeys of K\_b: K\_lbl1, K\_enc1, K\_lbl2, K\_enc2 = HKDF(K\_b, "I1-label" | "I1-enc" | "I2-label" | "I2-enc").

## 5. Data structures

### 5.1 Records and tuples

- Record: one full telemetry reading, identified by a random 128-bit rid. Its payload is stored encrypted at the edge or cloud under rid.
- Tuple t = (op, rid, a, ts): op is INS (0x00), DEL (0x01) or DUMMY (0x02, created only by the TP); rid names the record; a is the indexed value in \[0, m); ts is the event time. Section 6.1.1 explains every field.
- Deletion request: a tuple with op = DEL and the rid and a of the record to delete. A vehicle sends it through the normal relay (the envelope hides that it is a deletion, Section 6.1); the TP may also issue it directly. If the TP keeps an optional local map rid to a for live records it can verify the request; without it, a wrong a produces a tombstone that cancels nothing (harmless but leaves the record in place).

### 5.2 TDAG over \[0, M)

A node is (level k, start s) covering \[s, s + 2^k - 1\].

- Level 0: every integer start (leaves).
- Level k >= 1: regular nodes with s a multiple of 2^k, plus injected nodes with s an odd multiple of 2^(k-1) (injected nodes at the root level do not exist).
- A node exists only if s + 2^k <= M.
- A point p is covered by at most 2h nodes: one leaf, one root, and at most two per level 1..h-1.
- Node label = encode(k, s) as fixed-width bytes.

**SRC cover(lo, hi)** returns the smallest node containing \[lo, hi\]:

1. If lo = hi return the leaf (0, lo).
2. For k from max(1, ceil(log2(hi - lo + 1))) up to h: a. Candidates: s1 = floor(lo / 2^(k-1)) \* 2^(k-1), then s2 = s1 - 2^(k-1). b. Return the first candidate with s >= 0, s + 2^k <= M and hi < s + 2^k.
3. The root always qualifies.

Tie-break (larger s first) is deterministic so equal ranges always produce equal tokens. Guarantee: the returned node has size at most 4R (Demertzis et al., Lemma 6.1).

### 5.3 Static SSE dictionary (per index)

A Pi\_bas-style dictionary, but with the entry value encrypted under a key the server never receives:

- For keyword w (a node label): tk(w) = F(K\_lbl, w).
- Entry c (c = 0, 1, 2, ...): label = F(tk(w), c); value = AEAD(K\_enc, plaintext; AD = label).
- The dictionary is stored shuffled, keyed by label. The server holds only labels and ciphertexts.
- Search with token tk: the server computes F(tk, c) for c = 0, 1, ... and returns the ciphertexts until a label is missing. It cannot decrypt them.

Plaintext formats (fixed width, zero-padded):

- I1 entry: (u, lo\_u, hi\_u), where u is a domain value and \[lo\_u, hi\_u\] is its position range in the sorted tuple list.
- I2 entry: (rid, op, a, ts), where ts is the event time of the measurement.

### 5.4 One batch index = (I1, I2)

Given tuples sorted by a with random tie-breaks, positions 0..n-1:

- **I1** (over the domain TDAG1): for each distinct value u with position range \[lo\_u, hi\_u\], add the entry (u, lo\_u, hi\_u) under every TDAG1 node that covers u.
- **I2** (over positions TDAG2, size M2 = next power of two >= n): for each position p holding tuple (op, rid, a, ts), add the entry (rid, op, a, ts) under every TDAG2 node that covers p.
- **Padding:** pad every keyword's entry list up to the next power of x with DUMMY entries. An I2 dummy carries the rid of a random real record from the same batch, so a dummy fetch is indistinguishable from a real fetch at the payload store. I1 dummies carry random values with the DUMMY marker.

## 6. Algorithms

### 6.1 Upload and relay (vehicle, edge, TP)

1. Vehicle: build the tuple T = (op, rid, a, ts). For an insertion, rid is a fresh random 128-bit value and oid = rid. For a deletion, rid is the record to delete and oid is a fresh random 128-bit decoy.
2. Vehicle: ct\_p = AEAD(K\_p, pad(payload, P); AD = oid). For a deletion, ct\_p is random bytes of the same length, so the edge cannot tell the two apart.
3. Vehicle: seq = previous seq + 1; ct\_t = AEAD(K\_t, T; AD = vid || seq || oid).
4. Vehicle: send the envelope E = (vid, seq, oid, ct\_p, ct\_t) to the nearest edge.
5. Edge: store (oid, vid, ct\_p) in the payload store and queue (vid, seq, oid, ct\_t). Every rho seconds, send the queue to the TP over an authenticated channel and keep each item until the TP acknowledges it.
6. TP: for each relayed item, derive K\_t from vid, decrypt ct\_t and check the AD. Reject a repeated (vid, seq). If seq skips ahead, ask the edge for the missing numbers. Add T to the open-batch buffer, add oid to the decoy list if op = DEL, then acknowledge (vid, seq) to the edge.

**What a misbehaving edge can do.** It can drop a tuple (the TP sees a gap in seq and asks for it; if the edge cannot produce it, the TP logs an incident and the record stays unsearchable), replay one (rejected by the repeated seq), reorder tuples (harmless, because batches sort by value and use ts), or alter one or swap a payload between records (rejected by the AEAD tag and the AD binding). It cannot read any value, because it holds no key. Guardrails: each vehicle keeps its own seq counter; oid comes from a CSPRNG and is never derived from a, ts or vid; all envelopes have the same length.

### 6.1.1 Envelope field reference: what the vehicle sends

The vehicle sends one envelope E = (vid, seq, oid, ct\_p, ct\_t) per record, and the tuple T = (op, rid, a, ts) travels inside ct\_t. This table lists every value, who can read it, and why it exists.

| # | Field | Size | Readable by | What it is and why it exists |
| --- | --- | --- | --- | --- |
| 1 | vid | 8 bytes | Edge, TP | Vehicle id. The TP derives K\_p and K\_t from it, and the stores return it with each payload. The edge already knows who is connected, so this reveals nothing new. |
| 2 | seq | 8 bytes | Edge, TP | Per-vehicle counter, +1 per envelope. It lets the TP detect replayed envelopes (a repeat) and dropped ones (a gap). It is bound into the AD of ct\_t, so the edge cannot renumber an envelope. |
| 3 | oid | 16 bytes | Edge, TP | Outer id: the key under which the edge stores ct\_p. For an insertion it equals rid. For a deletion it is a random decoy, so the edge sees the same kind of envelope either way. Drawn from a CSPRNG, never derived from a, ts or vid. |
| 4 | ct\_p | 1,052 bytes (12 nonce + P + 16 tag, with P = 1 KiB) | Edge stores it; TP decrypts it | Payload ciphertext. The plaintext is the full telemetry reading (speed, position and whatever else is sent), padded to P so all payloads look alike. AD = oid. For a deletion it is random bytes of the same length. |
| 5 | ct\_t | 55 bytes (12 + 27 + 16) | TP only | Ciphertext of the tuple T (27 bytes of plaintext) under K\_t, with AD = vid, seq, oid. The edge relays it but cannot read it. |
| 6 | op | 1 byte, inside ct\_t | TP only | Operation: INS (0x00) or DEL (0x01). DUMMY (0x02) is created only by the TP when it pads an index. |
| 7 | rid | 16 bytes, inside ct\_t | TP only | The record the tuple refers to. For INS it equals oid; for DEL it is the record to delete. It links index entries to payloads: index entries store rid, and the TP fetches the payload by rid. |
| 8 | a | 2 bytes, inside ct\_t | TP only | The indexed attribute: speed in km/h, clamped to \[0, m). It is the only value that range queries search on. Two bytes leave room for a larger domain later. A copy of the speed also sits in the payload; the TP indexes the tuple's copy. |
| 9 | ts | 8 bytes, inside ct\_t | TP only | Event time of the measurement (Unix milliseconds, vehicle clock). It sets each batch's time range in the manifest (for scoped routing) and lets the TP filter results to the query's time window exactly. The edge never sees it; it sees only when the envelope arrives. |

Sizes assume vid and seq of 8 bytes each, which are adjustable design choices. One envelope is 8 + 8 + 16 + 1,052 + 55 = 1,139 bytes. What the edge relays to the TP is 8 + 8 + 16 + 55 = 87 bytes, because the payload stays at the edge. Every AEAD uses a fresh random 96-bit nonce stored in front of its ciphertext. The vehicle never sends a key, an index, or the value a in the clear.

### 6.2 BuildBatch (TP), once per interval Delta

1. At the end of each interval Delta, close the open batch: take all tuples in the buffer (T\_b), deduplicate by (rid, op), and start an empty buffer. A tuple that arrives late goes into the next batch.
2. Derive K\_b and the subkeys (gen = 0).
3. Sort T\_b by a (random tie-break). Assign positions.
4. Build I1 and I2 as in 5.4, including padding.
5. Upload (b, I1, I2) to the edge. Add a level-0 entry to the manifest with the time range \[min ts, max ts\] of T\_b.

### 6.3 Query (TP, for range \[lo, hi\])

A query is (lo, hi) with an optional time window \[t1, t2\]; without one, the window is unbounded. The TP first selects which indexes to search:

- **scoped (default):** search every index in the manifest whose time range overlaps \[t1, t2\], on whichever tier holds it. A recent query therefore reaches only the edge. The servers learn which indexes were queried, hence the rough time window.
- **hide:** search every index on both tiers, whatever the window. The servers learn nothing about the window, at the cost of always touching the cloud.
- **Both modes:** the TP also scans its open-batch buffer locally, with no server involved.

For every selected index X, run in parallel:

**Round 1**

1. c1 = SRC\_TDAG1(lo, hi); tk1 = F(K\_lbl1(X), c1); send tk1 to the index holder.
2. The holder returns the ciphertext list L1.
3. The TP decrypts L1, discards DUMMY entries, and keeps pairs with lo <= u <= hi.
4. If none remain: the index contributes nothing. To keep the message count uniform, still send a random token in Round 2.
5. Otherwise set w' = \[min lo\_u, max hi\_u\]. Qualifying values are consecutive in sorted order, so their position ranges are contiguous.

**Round 2**

1. c2 = SRC\_TDAG2(w'); tk2 = F(K\_lbl2(X), c2); send tk2.
2. The holder returns the ciphertext list L2.
3. The TP decrypts L2 and keeps entries with lo <= a <= hi and t1 <= ts <= t2 (this drops false positives from the covering node).

**Combine (TP)**

1. Process the selected indexes in order of time (older first), then the open-batch buffer last, as the newest data.
2. INS adds rid to the live set; a DEL with the same rid removes it; DUMMY is ignored.
3. For the open batch, scan the buffer: every buffered INS with lo <= a <= hi and t1 <= ts <= t2 is added, and every buffered DEL removes its rid.
4. The result is the live set.

**Fetch**

1. The TP requests from the matching store (edge or cloud, by the tier of the index each rid came from) the payloads for all rids returned in L2: live, deleted, false positive and dummy alike, not only the live set. This keeps the fetch volume equal to the padded list volume.
2. For the open batch, the TP requests the matching rids from the edge plus decoy rids drawn at random from the buffer, up to the next power of x.
3. The TP decrypts the live payloads with K\_p derived from vid (the store returns vid with each payload), checks AD = rid, and returns them to the user.

Cost note: fetching all returned rids spends bandwidth to hide the true result size. The ratio fetched/true is a measured parameter in evaluation.

### 6.4 Consolidate (TP), when s indexes exist at a level

1. Download the s indexes. Decrypt every I2 entry; discard DUMMY; deduplicate by (rid, op, a) (each tuple appears under several nodes).
2. Cancel each INS that has a matching DEL (same rid and a). Cancelled records, together with the oids on the decoy list, are marked for payload purge.
3. Build the merged index with a fresh key (gen + 1) and a new id; repeat 5.4 on the surviving tuples (INS and unmatched DEL tombstones).
4. Upload the merged index to the target tier (cloud once the level exceeds W). Delete the old indexes. Atomically swap the manifest.
5. Move surviving payloads to the cloud when the merged index lands there; purge cancelled payloads and decoys in one shuffled purge list.

**Deletion window.** A tombstone cancels its record only when the two indexes meet in a merge, so deleting an old record can wait until a high-level consolidation. Mitigation options (decision pending): periodic forced compaction every T\_full, or immediate payload purge (6.5).

**Open-batch deletions.** A DEL for a record still in the open batch is applied at once: the TP removes the matching INS from the buffer, so neither tuple ever enters an index. The payload stays at the edge until the next consolidation purges it with the other cancelled records.

### 6.5 Optional: immediate payload purge

The TP asks the store to delete the payload for rid at deletion time. Effect: the record becomes unrecoverable at once. Leakage: the store learns which rid was deleted and when. Disabled in the baseline.

## 7. Worked example (correctness check)

Domain m = 8 (h = 3). Tuples sorted by value, positions 0..5 with values 2, 2, 2, 4, 5, 5. Query \[3, 5\].

1. I1 leaf entries: (2, \[0, 2\]), (4, \[3, 3\]), (5, \[4, 5\]).
2. SRC\_TDAG1(3, 5): R = 3, so k starts at 2. s1 = floor(3/2) \* 2 = 2, hi = 5 < 2 + 4 = 6, so the node is \[2, 5\] (an injected node).
3. Round 1 returns the entries for values in \[2, 5\]: all three. The TP keeps u in \[3, 5\]: (4, \[3, 3\]) and (5, \[4, 5\]). So w' = \[3, 5\].
4. TDAG2 has M2 = 8. SRC\_TDAG2(3, 5) is again node \[2, 5\]. Round 2 returns positions 2..5.
5. The TP filters on a: position 2 has a = 2, which is outside \[3, 5\], so it is a false positive and is dropped. The result is positions 3, 4, 5 (three records).

Use this as unit test 1.

## 8. Leakage per message

| Message | What the receiving server learns |
| --- | --- |
| Vehicle envelope (to edge) | vid, seq, oid, upload time, length (fixed). The edge cannot tell insertions from deletions: both carry a random oid and equal-length ciphertexts |
| Relay (edge to TP) | Nothing new about values. The edge decides what to forward and when; the TP's acknowledgements show which (vid, seq) arrived |
| Batch push | Index id, entry counts of I1 and I2 (hence approximate n and distinct-value count), time |
| Query routing | Scoped mode: which indexes and tier are queried, hence the rough time window. Hide mode: only that a query happened |
| Round-1 token | Deterministic token per (index, node): repetition = search pattern at node level; timing |
| Round-1 response | Number of ciphertexts (padded list length); which ciphertexts (index-level access pattern) |
| Round-2 token and response | Same as Round 1, for TDAG2 |
| Payload fetch | The set of rids requested (all rids in L2, padded; open-batch matches padded with decoys); timing |
| Consolidation | Old index ids downloaded, new index id uploaded, sizes; entry contents unlinkable across generations because of fresh keys, shuffling and fresh nonces; a shuffled purge list (cancelled rids and decoy oids), at consolidation time |

Baseline leakage functions follow the TODS definitions for SRC-i1: L1 = (m, n, n'), L2 = (search pattern, access pattern, node aliases in both TDAGs, unique values in the Round-1 result, node-to-node link between TDAG1 and TDAG2).

**Important caveat.** Payload rids are stable across consolidation. The server can therefore keep co-occurrence knowledge of rids from earlier fetches even after the index is re-encrypted. Fresh index keys reset token linkage and index content, **not** this access-pattern knowledge. To reset it as well, re-randomise rids and re-encrypt payloads at consolidation (flag REKEY\_PAYLOADS, off in v1, costs bandwidth proportional to payload volume). Do not claim consolidation resets access-pattern knowledge unless this flag is implemented and evaluated.

## 9. Phase 2 interface: oblivious edge storage

The edge stores each dictionary behind a minimal interface so the backend can be swapped:

- put(label, ciphertext), get(label) -> ciphertext or none, and a bulk list for one token.

Phase 2 replaces the backend with an oblivious block store and bounds the number of accesses per search by the padded maximum list length. The oblivious construction is not specified here. It must be designed and analysed separately, and the leakage table in Section 8 is not updated until it is.

## 10. Implementation guardrails

- Never reuse a (key, nonce) pair. Always bind AEAD associated data (label, rid).
- Fixed-width encodings everywhere. Pad before encrypt. No length-dependent branches on secrets. Constant-time comparison for tags.
- Never send K\_lbl, K\_enc or MK to any server. Tokens only.
- rid must come from a CSPRNG and must never be derived from a, time, or vid.
- Do not log tokens or decrypted values on the TP in production builds.
- Clamp attribute values to \[0, m) before indexing.
- Randomise tie-breaks and dictionary order with CSPRNG shuffles.
- Keep index construction and querying deterministic given the key, to allow reproducible tests.

## 11. Test plan

1. The worked example in Section 7.
2. Property test: for random datasets and ranges, query result equals the plaintext filter result.
3. Update tests: insert, delete, query before and after consolidation; resurrected-record check.
4. Padding test: all keyword list lengths are powers of x; dummies never appear in results.
5. Leakage test: replay a query log and verify the server-side observable trace matches Section 8 only.
6. Attack evaluation: Lacharité and Grubbs reconstruction against (a) Log-URC, (b) Log-SRC-i1, (c) SRC-i1 with padding and rid rekeying.
7. Relay test: duplicated, dropped, reordered and tampered envelopes are rejected or detected by the TP.
8. Open-batch test: a query returns the same result before and after the open batch is built into an index.
9. Routing test: scoped and hide modes return identical results for the same query.

## 12. Open items

- Deletion-window policy (forced compaction versus immediate purge).
- Choice of s, W, Delta and rho by experiment, including the freshness versus search-cost trade-off of the batch interval.
- Oblivious edge construction (Phase 2) and result verification against a lazy edge.
- Multi-attribute and spatio-temporal queries.
- TP deployment: one logical TP running at several sites near users, so the edge actually shortens user latency; to be measured.
