# Range-SSE Phase 1 Protocol Specification (v0.1.1)

Nov 1, 2026 · @Saran Prithvick

## 1. Scope and design decisions

Phase 1 is a single-writer, dynamic range-searchable encrypted store: the Data Owner (DO) sends records to a trusted Private Cloud Server (PCS), the PCS alone builds encrypted indexes and uploads them with encrypted payloads to an honest-but-curious Public Cloud (CS), and Data Users (DU) send range queries to the PCS. No edge nodes appear in Phase 1; Section 13 lists the hooks kept for them.

Baseline construction: Logarithmic-SRC-i1 (Demertzis et al., ACM TODS 2018, Sec. 6.3) per batch, made dynamic with the batch-and-merge method of TODS Sec. 9 (also the static-to-dynamic idea of SDa, NDSS 2020).

Design decisions:

- **Single writer.** Only the PCS writes to the CS. The DO never talks to the CS. This keeps the TODS assumption that only the owner updates the index, so file-injection attacks by third parties do not apply.
- **Single range attribute.** Speed, integer km/h, domain \[0, 256). Records also carry an event time ts, used to filter results by time and to route queries to indexes.
- **Batches.** The PCS buffers incoming records for an interval Delta (or until B_max records), then builds one static index for the batch under a fresh key and uploads it. Records in the open buffer are searchable at once, from PCS memory.
- **Consolidation.** When s indexes exist at one level, the PCS downloads them, merges them, and uploads one index at the next level under a fresh key (log-structured merge).
- **PCS-assigned record ids.** The PCS gives each record two random 128-bit ids: a handle, which the DO keeps for deletes and which never changes, and a storage rid, under which the payload is stored and which may change at consolidation (rekey_payloads). The CS sees only storage rids, never a handle or a vehicle id.
- **Two I1 modes.** `local` (default): the PCS keeps each index's I1 as a small table and queries need one round to the CS. `remote`: I1 is an encrypted index on the CS, exactly as in TODS, and queries need two rounds. `remote` exists so results can be compared with the paper.
- **Deletion.** Tombstones, applied with delete-wins semantics at query time, so a deleted record never appears in a result. Ciphertext is removed from the CS at consolidation.
- **No verification in Phase 1.** AEAD detects modified entries; omitted entries are not detected. Verifiable results are an open item.
- **Users never hold search keys.** Access control and revocation are an access-control list (ACL) at the PCS.

## 2. Parties, trust model and state

The PCS is the only party that holds keys or sees plaintext; the CS is the adversary.

&#91;embedded content: Phase 1 architecture · 4 parties, 6 message flows\]

The DO and DU only ever talk to the PCS; every message the cloud sees comes from the PCS and carries ciphertext, tokens or random rids.

| Party                      | Trust                                            | Holds                                                                            | Does                                                                                                    |
| -------------------------- | ------------------------------------------------ | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Data Owner (DO)            | Trusted, authenticated to PCS                    | Its own records; rids returned by PCS                                            | Sends records and deletion requests to the PCS over an authenticated, encrypted channel (TLS)           |
| Private Cloud Server (PCS) | Fully trusted                                    | Master keys, manifest, local I1 tables, open-batch buffer, record directory, ACL | Assigns rids, builds batch indexes, uploads them, answers queries, runs consolidation, decrypts results |
| Public Cloud (CS)          | Honest-but-curious, persistent, does not collude | Encrypted indexes and encrypted payloads only                                    | Stores what the PCS uploads, answers tokens, returns ciphertexts                                        |
| Data User (DU)             | Authenticated; may be curious but holds no keys  | A login credential                                                               | Sends range queries to the PCS and receives plaintext results it is authorised to see                   |

**Adversary.** The CS follows the protocol but records everything it observes: uploads, tokens, responses, payload requests, deletions and their timing. It sees nothing on the DO-to-PCS or DU-to-PCS channels. Integrity attacks (omitting or replaying entries) are out of scope for Phase 1.

**PCS state.**

- **Manifest:** for each active index: index_id, level, tier (always cloud in Phase 1), n (tuple count), M2, time range \[min ts, max ts\], and the local I1 table when i1_mode = local.
- **Open and closing buffers:** plaintext tuples and plaintext payloads of the current interval (open) and of the batch being built (closing, Section 7.3).
- **Record directory:** keyed by handle: (rid, a, ts, state, location), where state is LIVE or DELETE_PENDING and location is `open`, `closing` or the index_id that holds the INS. About 100 bytes per record, about 200 with its database indexes (measured; M7 reports the exact figure). It lets the DO delete by handle and lets consolidation drop tombstones safely.
- **Upload log:** every index_id is written here before its upload starts, and the payload ciphertext of each build is persisted here before upload. Recovery (Section 7.6) uses it to find orphans and to retry without re-encrypting.
- **ACL:** DU identities and roles.
- **Maintenance lock:** deletes and the commit steps of builds and merges take this lock, so a merge always sees stable record states. Inserts and queries do not take it.

## 3. Parameters and primitives

All parameters are configuration values; the defaults below are starting points to sweep in evaluation.

| Name               | Meaning                                                                                                                        | Default                  |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------ | --------------------------------- |
| m, h               | Domain size and TDAG1 height, M = 2^h >= m                                                                                     | 256, 8                   |
| Delta              | Batch interval                                                                                                                 | 60 s (sweep 10 to 300 s) |
| B_max              | Maximum tuples per batch, INS and DEL together; a full buffer closes the batch early, taking the oldest B_max tuples           | 2^20                     |
| s                  | Consolidation step: merge s indexes at one level                                                                               | 4                        |
| x                  | Padding base: each entry list is padded to the next power of x                                                                 | 2                        |
| P                  | Fixed payload plaintext size (padded before encryption)                                                                        | 1024 bytes               |
| max_data_len       | Largest data field a record may carry, P - 32                                                                                  | 992 bytes                |
| T_late, T_skew     | Accepted event-time window: ts in \[now - T_late, now + T_skew\]                                                               | 24 h, 5 min              |
| L_lbl              | Dictionary label length                                                                                                        | 16 bytes                 |
| i1_mode            | Where I1 lives: `local` (PCS table, 1 round) or `remote` (CS index, 2 rounds)                                                  | local                    |
| route              | Which indexes a query touches: `all`, or `scoped` (only indexes whose time range overlaps the query window)                    | all                      | day evening, before Thursday’s re |
| fetch_policy       | Payloads requested per query: `all_l2` (every rid in the returned lists, including false positives and dummies) or `live_only` | all_l2                   |
| immediate_purge    | Delete a payload from the CS when the DO deletes it, instead of at consolidation                                               | false                    |
| rekey_payloads     | At consolidation, give surviving live records fresh storage rids and re-encrypt their payloads                                 | false                    |
| snapshot_timeout_s | How long cleanup waits for a query snapshot; a query older than this fails with SnapshotExpired                                | 60 s                     |

**Primitives** (lambda = 128-bit security, 256-bit keys):

- PRF F = HMAC-SHA256, output truncated where a shorter value is stated.
- AEAD = AES-256-GCM. Nonce rules are in Section 6.3 and Section 4.
- KDF = HKDF-SHA256.
- Randomness from the OS CSPRNG only.

## 4. Key hierarchy

Two master keys live only at the PCS; every other key is derived from them, so the PCS stores no per-index or per-record keys.

- **Master keys:** MK_idx and MK_pay, 32 random bytes each, generated at setup. At rest they are sealed with a passphrase: scrypt (N = 2^15, r = 8, p = 1) derives a wrapping key, and AES-256-GCM encrypts the two keys. File format: `RSMK1` || salt || nonce || ciphertext.
- **KDF conventions:** HKDF-SHA256 with salt = none (the RFC 5869 zero salt) and output length 32. The info string is an ASCII label followed by the raw 16-byte id. All integers are big-endian; node starts and I1 positions are unsigned.
- **Index key:** K_X = HKDF(MK_idx, info = "index" || index_id), where index_id is a fresh random 128-bit value for every batch index and every merged index. A merged index always gets a new index_id, so it always gets a new key.
- **Index subkeys:** K_lbl1, K_enc1, K_lbl2, K_enc2 = HKDF(K_X, info = "I1-label" | "I1-enc" | "I2-label" | "I2-enc"). The I1 subkeys are used only when i1_mode = remote.
- **Payload key:** K_rid = HKDF(MK_pay, info = "payload" || rid), where rid is the storage rid. Each key encrypts exactly one payload, once. A rekeyed record gets a new storage rid, so it also gets a new key.
- **Transport:** every client authenticates with a bearer token: DO, DU and admin to the PCS, and the PCS to the CS. The prototype may run without TLS on localhost; any other deployment must use TLS 1.3. These are transport credentials, not part of the scheme.

No key, subkey or master key is ever sent to the CS. The CS only receives tokens (Section 6.3) and ciphertexts.

## 5. Data model

A record is one telemetry reading; the index stores a 27-byte tuple per record, and the payload is stored separately under the record's rid.

**Record** (DO to PCS):

| Field | Type                  | Notes                                                                                                         |
| ----- | --------------------- | ------------------------------------------------------------------------------------------------------------- |
| vid   | 8 bytes               | Vehicle id. Seen only by DO and PCS; stored inside the encrypted payload, never in an index entry or a CS key |
| ts    | int64, Unix ms        | Event time. The PCS rejects ts outside \[now - T_late, now + T_skew\], defaults 24 h and 5 min                |
| speed | integer km/h          | The range attribute a. The PCS clamps it to \[0, m) and records that it clamped                               |
| data  | bytes, at most P - 32 | Everything else the DO wants to keep with the record                                                          |

**Tuple** t = (op, rid, a, ts), fixed 27-byte encoding, big-endian:

| Field | Bytes | Values                                                                                                         |
| ----- | ----- | -------------------------------------------------------------------------------------------------------------- |
| op    | 1     | INS = 0x00, DEL = 0x01, DUMMY = 0x02 (DUMMY is created only by the PCS when padding)                           |
| rid   | 16    | Storage rid: random 128 bits from the CSPRNG, assigned by the PCS; never derived from vid, ts, a or the handle |
| a     | 2     | uint16, the clamped speed                                                                                      |
| ts    | 8     | int64, the record's event time                                                                                 |

A DEL tuple (tombstone) carries the **same** a and ts as the INS it cancels, copied from the record directory. This guarantees that any query that returns the INS also returns the tombstone (Section 7.4).

**Payload.** The PCS serialises each record into exactly P bytes:

| Field                        | Bytes  |
| ---------------------------- | ------ |
| vid                          | 8      |
| ts, int64                    | 8      |
| a, uint16                    | 2      |
| len(data), uint32            | 4      |
| reserved, zero               | 10     |
| data, then zero padding to P | P - 32 |

Decoding rejects non-zero reserved or padding bytes. The PCS stores Enc_payload = nonce (12) || AES-GCM(K_rid, plaintext, AD = rid) || tag (16), 1,052 bytes for P = 1024, on the CS under the storage rid.

**Record directory** (PCS only): handle to (rid, a, ts, state, location), where state is LIVE or DELETE_PENDING and location is `open`, `closing` or the index_id that holds the INS. An entry is removed when a delete hits a record in the open buffer, or in the commit transaction of the consolidation that cancels the record's INS with its tombstone (Section 7.5 step 7).

## 6. Index structures

Each batch index is two TDAG-keyed encrypted dictionaries: I2 over the value-sorted tuple positions (always on the CS), and I1 over the speed domain (a PCS table in `local` mode, an encrypted dictionary on the CS in `remote` mode).

### 6.1 TDAG over \[0, M)

A node is (k, s), level k and start s, covering \[s, s + 2^k - 1\]. M is a power of two, H = log2 M.

- Level 0: every s in \[0, M) (the leaves).
- Level k >= 1: every s that is a multiple of 2^(k-1) with s + 2^k <= M. Multiples of 2^k are the binary-tree nodes; odd multiples of 2^(k-1) are the injected nodes. At k = H only s = 0 (the root) exists.
- Label encoding: encode(k, s) = 1 byte k || 8 bytes s, big-endian.

**covers(p, M)** lists every node containing point p, at most 2H nodes:

1. Emit (0, p).
2. For k = 1 to H: c = floor(p / 2^(k-1)) \* 2^(k-1). For s in {c, c - 2^(k-1)}: emit (k, s) if s >= 0 and s + 2^k <= M.

Both candidates contain p by construction, so only the bounds need checking.

### 6.2 SRC cover

**src(lo, hi, M)** returns the smallest node containing \[lo, hi\], of size at most 4R where R = hi - lo + 1 (TODS Lemma 6.1):

1. If lo = hi, return (0, lo).
2. For k = max(1, ceil(log2 R)) to H: s = floor(lo / 2^(k-1)) \* 2^(k-1). Return (k, s) if s + 2^k <= M and hi <= s + 2^k - 1.
3. Unreachable; implementations raise an assertion error here.

Only one candidate per level is needed. The other node at level k that contains lo starts at s - 2^(k-1); if it contained \[lo, hi\], the range would fit in the aligned level-(k-1) node starting at s, which the loop checks first. So equal ranges always give equal nodes and equal tokens. `covers` (6.1) still needs both candidates, because a point lies in both.

### 6.3 Encrypted dictionary

One dictionary per (index, TDAG). A keyword w is a node label; its entry list has length len(w). For keys K_lbl and K_enc:

- Token: tk(w) = F(K_lbl, encode(w)), 32 bytes.
- Entry c (c = 0, 1, ..., len(w) - 1): label = first 16 bytes of F(tk(w), uint32(c)); value = AES-GCM(K_enc, nonce = first 12 bytes of label, plaintext, AD = label). Only ciphertext || tag is stored; the nonce is recomputed from the label.
- The builder checks that the first 12 bytes of all labels in one dictionary are distinct, which also makes the labels distinct. On a collision (probability about 2^-37 for 2^30 entries) it discards the index and rebuilds it under a new index_id. This makes every nonce unique under its key.
- The dictionary is uploaded as (label, value) pairs in a random order and stored by the CS as a hash table keyed by label.
- Search(tk): for c = 0, 1, ...: compute the label; stop at the first missing label; return the values found. The CS can follow a token but cannot decrypt any value.

Plaintext formats, fixed width:

| Dictionary       | Plaintext                                 | Bytes          | Stored entry size       |
| ---------------- | ----------------------------------------- | -------------- | ----------------------- |
| I2               | tuple (op, rid, a, ts)                    | 27             | 16 + 27 + 16 = 59 bytes |
| I1 (remote mode) | (u, lo_u, hi_u), u = 0xFFFF marks a dummy | 2 + 8 + 8 = 18 | 16 + 18 + 16 = 50 bytes |

### 6.4 Batch index

Input: a list T of n >= 1 tuples (INS and DEL; no DUMMY).

1. Sort T by a, breaking ties with a CSPRNG shuffle. Position p holds the p-th tuple.
2. M2 = max(2, next power of two >= n), H2 = log2 M2.
3. **I2:** for each position p and each node in covers(p, M2), append the tuple at p to that node's list. Shuffle each list.
4. **I1, local mode:** a prefix-count array C\[0..m\], where C\[v\] is the number of tuples with a < v. The positions of all tuples with lo <= a <= hi are \[C\[lo\], C\[hi + 1\] - 1\], empty when C\[lo\] = C\[hi + 1\]. Size: (m + 1) x 4 bytes, about 1 KB per index for m = 256.
5. **I1, remote mode:** for each distinct value u with positions \[lo_u, hi_u\], append (u, lo_u, hi_u) to the list of every node in covers(u, M).
6. Pad (6.5), encrypt each dictionary (6.3), shuffle, upload.

In I2 each tuple appears in at most 2 x H2 lists, so I2 holds at most 2 x H2 x n entries before padding: for n = 2^20 that is up to 40 entries, about 2.4 KB per tuple. This is the main storage cost and is reported in evaluation.

### 6.5 Padding

Every non-empty list of length l is padded with DUMMY entries to length x^ceil(log_x l). Empty nodes have no entries and are not stored.

- I2 dummy: (DUMMY, rid of a uniformly random INS tuple of the same index, a = 0, ts = 0). Fetching its payload looks like fetching a real one. Only an index with no INS tuple (a tombstone-only batch) takes the rid from a DEL tuple; its payload may already be gone, which is not an integrity error.
- I1 dummy: (0xFFFF, 0, 0).

A TDAG2 node lying fully inside \[0, n) already holds exactly 2^k entries, so for x = 2 only nodes that cross position n receive I2 dummies.

## 7. Algorithms

Five operations (insert, delete, build batch, query and consolidate), plus recovery at startup. All run at the PCS; the CS only stores, searches by token and returns ciphertext.

### 7.1 Insert (DO to PCS)

1. Authenticate the DO. Reject ts outside \[now - T_late, now + T_skew\] and data longer than max_data_len; clamp a to \[0, m) and count the clamp in admin stats.
2. handle = 16 random bytes; rid = 16 independent random bytes. Both from the CSPRNG.
3. Append (INS, rid, a, ts) and the payload plaintext to the open buffer; write both to the PCS write-ahead log.
4. Directory\[handle\] = (rid, a, ts, LIVE, open).
5. Return the handle to the DO once the log write is durable.
6. If the buffer holds B_max tuples, close the batch now (7.3).

### 7.2 Delete (DO to PCS, by handle)

All of 7.2 runs under the maintenance lock (Section 2).

1. Look up the handle in the directory. Unknown handle or state DELETE_PENDING: return an error; nothing changes (deletes are idempotent).
2. If location = open: remove the INS tuple and its payload from the open buffer and remove the directory entry. No tombstone is created and the CS never sees the record.
3. Otherwise (location = closing, or an index_id): append (DEL, rid, a, ts) to the open buffer, with rid, a and ts copied from the directory, and set state = DELETE_PENDING. A tombstone has no payload. A record in the closing buffer gets a tombstone because its INS is about to be indexed.
4. If immediate_purge is on, ask the CS to delete the payload stored under rid. For a record in the closing buffer, the purge waits until that batch commits, since its payload may not be on the CS yet. For a record in the closing buffer, the pending purge is queued inside the batch commit, so recovery retries it. For an already-indexed record, a purge interrupted by a crash is not retried: the record stays DELETE_PENDING and its payload stays on the CS until consolidation purges it.

### 7.3 Build batch (every Delta, or when the buffer is full)

1. Move the oldest B_max tuples (or all, if fewer) from the open buffer to the closing buffer, and set their directory location to `closing`. The closing buffer is still searched by queries (7.4 step 4) until step 6 completes. An empty buffer produces no index.
2. Encrypt the payload of every INS tuple (Section 5) and persist the ciphertexts in the upload log. Upload them to the CS in one request, in random order. A retry re-uploads the persisted bytes and never re-encrypts. Payloads go first, so no index ever points to a missing payload.
3. index_id = 16 random bytes; derive K_X and its subkeys. Write index_id to the upload log before any part of the index is uploaded.
4. Build I2 and I1 (Section 6.4), pad, encrypt and upload.
5. When the CS acknowledges, under the maintenance lock and in one transaction: add a manifest entry (index_id, level 0, n, M2, time range \[min ts, max ts\] of its tuples, and the C array in local mode), and set the directory location of each INS to index_id.
6. Drop the closing buffer and the upload-log entries of this build.

### 7.4 Query (DU to PCS)

Input: a speed range \[lo, hi\] with 0 <= lo <= hi < m, and an optional time window \[t1, t2\] (unbounded when absent).

1. Authenticate the DU and check the ACL.
2. Take a snapshot of the manifest, the open buffer and the closing buffer together, under a short lock, and register it so cleanup (7.5 step 8) waits for it. Select indexes: all of them when route = all; only those whose time range overlaps \[t1, t2\] when route = scoped.
3. For each selected index X, in parallel:
   1. **Local mode:** \[p1, p2\] = \[C\[lo\], C\[hi + 1\] - 1\]. If empty, skip X.
   2. **Remote mode:** node1 = src(lo, hi, M); send tk1 = F(K_lbl1, encode(node1)). Decrypt the returned list, drop dummies, keep entries with lo <= u <= hi. If none remain, send a random 32-byte token in place of tk2 and ignore its result. Otherwise \[p1, p2\] = \[min lo_u, max hi_u\].
   3. node2 = src(p1, p2, M2); send tk2 = F(K_lbl2, encode(node2)). The CS returns the values in counter order c = 0, 1, ...; the PCS recomputes each label from tk2 and c to get the nonce and AD.
   4. Decrypt every value. Record F_X = every rid in the list, including dummies and out-of-range tuples. Keep tuples with op != DUMMY, lo <= a <= hi and t1 <= ts <= t2, split into an INS set and a DEL set.
4. Scan the open and closing buffers with the same filters; add their INS tuples (payloads in memory) and DEL tuples to the two sets.
5. **Combine (delete wins):** live = rids in the INS set minus rids in the DEL set. Order does not matter: a rid is never reused, so any tombstone cancels its record. A tombstone carries the same a and ts as its INS, so whenever the INS passes the filters the tombstone does too, and its index is selected whenever the INS's index is.
6. **Fetch:** with fetch_policy = all_l2, request the payloads of the union of all F_X in one request, in random order; with live_only, request only live rids that came from indexes. Buffer records need no fetch.
7. Decrypt each live payload with K_rid and AD = rid; check that the header's a and ts equal the tuple's; return the live records to the DU. A failed decryption or mismatch is reported as an integrity error. A payload the CS reports missing is dropped silently if its record is no longer LIVE in the directory (deleted, or a dummy of a tombstone-only batch), and is an integrity error if it is LIVE. A query whose snapshot is older than snapshot_timeout_s fails with SnapshotExpired and returns no partial result. Release the snapshot.

### 7.5 Consolidate (when s indexes exist at level L)

Deletes wait while a merge runs (maintenance lock); inserts and queries do not.

1. Download the I2 dictionaries of the s indexes at level L in full.
2. Decrypt every entry, drop DUMMY entries, and deduplicate by (op, rid): each tuple appears under many nodes.
3. **Cancel:** for every rid that has both an INS and a DEL here, drop both and add rid to the purge set. Its directory entry is removed in step 7, not here.
4. **Tombstones without their INS:** keep a DEL if the directory still holds its record as DELETE_PENDING (its INS is in another index); otherwise drop it.
5. If rekey_payloads is on: for each surviving INS whose record is LIVE, draw a new storage rid, download and decrypt the payload, re-encrypt it under the new rid's key, persist the ciphertext in the upload log, upload it, and replace the rid in the tuple. The handle does not change. DELETE_PENDING records keep their rid so their tombstone still matches. Old payloads are not deleted here.
6. Build one index from the surviving tuples (Section 6.4) with a new index_id at level L + 1, written to the upload log first. Dummy rids follow 6.5, so they come only from the new index's INS tuples. If nothing survives, build nothing.
7. Upload it. On acknowledgement, in one atomic transaction: add the new manifest entry (time range from its surviving tuples), remove the s old entries, update directory locations, switch rekeyed records to their new rids, and remove the directory entries of cancelled records.
8. Once no registered query snapshot references the old indexes (or every such snapshot is older than snapshot_timeout_s): delete the s old indexes from the CS, then the purge set and, with rekeying, the old rids of rekeyed records, in one request, in random order.
9. If level L + 1 now holds s indexes, repeat.

Queries that started before step 7 keep using the old indexes from their snapshot, which stay on the CS until step 8. The merged index holds the same live records, so results do not change. Step 8 deletions waiting for a snapshot run at the next build, merge or restart, or on an explicit garbage-collection call. If a merge fails and is retried after a delete, payloads that the failed attempt rekeyed are never referenced and are purged with the retry's step 8.

### 7.6 Recovery (PCS startup)

Recovery makes the CS match the manifest and finishes any interrupted work. Every step is safe to repeat.

1. **Orphans:** delete from the CS every index_id in the upload log that the manifest does not reference. The storage API has no call that lists indexes, and none is added: an index the PCS never logged (one placed by the CS itself, or left after the PCS database is lost) is outside the threat model. It is never queried, so it leaks nothing. Losing the PCS database is a backup problem, not a recovery one.
2. **Interrupted cleanup:** finish any step-8 deletion of old indexes, purges and old rekeyed payloads.
3. **Interrupted builds and merges:** complete them from the upload log, re-uploading the persisted ciphertext and never re-encrypting.

After recovery, no acknowledged record is lost, no deleted record comes back, and the CS holds exactly the manifest's indexes, plus payloads of LIVE and DELETE_PENDING records.

## 8. Interfaces

Three interfaces: DO to PCS, DU to PCS, and PCS to CS. The PCS-to-CS interface is a small storage API so that a different backend (an edge node, or an oblivious store in a later phase) can replace the CS without touching the protocol.

**DO to PCS** (authenticated):

| Call        | Input                | Output                                 |
| ----------- | -------------------- | -------------------------------------- |
| insert      | vid, ts, speed, data | handle                                 |
| insert_many | list of records      | list of handles, same order            |
| delete      | handle               | ok, or error unknown / already deleted |

**DU to PCS** (authenticated, ACL-checked):

| Call  | Input                   | Output                                                   |
| ----- | ----------------------- | -------------------------------------------------------- |
| query | lo, hi, optional t1, t2 | list of (vid, ts, speed, data) for live matching records |

**PCS admin** (local only): add_user, remove_user (revocation takes effect on the next request), force_batch, force_consolidate (runs the normal merge of 7.5 now; it never merges a level holding fewer than s indexes), collect_garbage (runs pending step-8 deletions; the scheduler also runs it every Delta), stats (including the clamp counter).

**PCS to CS storage API.** The CS knows F (HMAC-SHA256) so it can follow tokens; it knows nothing else.

| Call            | Input                                             | Output                               |
| --------------- | ------------------------------------------------- | ------------------------------------ |
| put_payloads    | list of (rid, ciphertext)                         | ok                                   |
| get_payloads    | list of rid                                       | list of (rid, ciphertext or missing) |
| delete_payloads | list of rid                                       | ok                                   |
| put_dict        | index_id, name (I1 or I2), list of (label, value) | ok                                   |
| search          | index_id, name, token                             | list of values in counter order      |
| dump_dict       | index_id, name                                    | all (label, value) pairs             |
| delete_index    | index_id                                          | ok                                   |

The CS writes every call it receives to an append-only trace, one JSON line per call: time, call, index_id, name (I1 or I2), token, rids, labels, missing (rids it no longer holds), and sizes (req_count, req_bytes, resp_count, resp_bytes, missing_count). **Rule:** anything the CS receives or sends goes into the trace. This trace is exactly the adversary's view and is the input to the leakage tests and the attack evaluation in Section 12.

## 9. Worked example (unit test 1)

With m = 8 and six records, query \[3, 5\] returns exactly r3, r4, r5 with one false positive fetched; after deleting r4 and consolidating, the same query returns r3 and r5 with no false positive.

**Setup.** m = 8 (H = 3), x = 2, s = 2. One batch of six INS tuples, after sorting. Ties are shuffled, so r0, r1 and r2 can sit at positions 0 to 2 in any order; the table shows one outcome:

| Position | rid | a   |
| -------- | --- | --- |
| 0        | r0  | 2   |
| 1        | r1  | 2   |
| 2        | r2  | 2   |
| 3        | r3  | 4   |
| 4        | r4  | 5   |
| 5        | r5  | 5   |

n = 6, so M2 = 8. Prefix counts: C = \[0, 0, 0, 3, 3, 4, 6, 6, 6\] for v = 0 to 8.

**covers check.** covers(3, 8) = (0,3), (1,3), (1,2), (2,2), (2,0), (3,0): six nodes, which is 2H.

**Query \[3, 5\], local mode.**

1. &#91;p1, p2\] = \[C\[3\], C\[6\] - 1\] = \[3, 5\].
2. src(3, 5, 8): R = 3, k starts at 2, c = 2; node (2, 2) covers positions 2 to 5 and qualifies.
3. The list holds positions 2, 3, 4, 5: four entries, a full node, so no padding.
4. Position 2 has a = 2, outside \[3, 5\], and is filtered out. Result: r3, r4, r5. With all_l2 the PCS fetches four payloads: the rid at position 2 (one of r0, r1, r2), then r3, r4, r5.

**Same query, remote mode.** src(3, 5, 8) on TDAG1 is node (2, 2), covering values 2 to 5. Its list holds (2, 0, 2), (4, 3, 3), (5, 4, 5) plus one dummy (3 padded to 4). Keeping 4 and 5 gives \[3, 5\]; Round 2 is identical to local mode.

**Delete r4.** The directory gives a = 5, so the next batch holds one tuple (DEL, r4, 5, ts4): n = 1, M2 = 2, C\[3\] = 0 and C\[6\] = 1. The query \[3, 5\] maps to \[0, 0\], src gives the leaf (0, 0), and the tombstone comes back. Combine: {r3, r4, r5} minus {r4} = {r3, r5}.

**Consolidate (s = 2).** Both level-0 indexes merge. r4's INS and DEL cancel, r4 goes to the purge set, and the merged index holds values 2, 2, 2, 4, 5 at positions 0 to 4. The query maps to \[C\[3\], C\[6\] - 1\] = \[3, 4\]; src(3, 4, 8) = (1, 3), which covers exactly positions 3 and 4. Result: r3, r5, with no false positive.

## 10. Leakage

The CS learns sizes, timing, the node-level search pattern and the record-level access pattern of each index; it never learns a speed, a time, a vehicle id or a payload. The table is the whole adversary view; anything not listed is a bug.

| Event                               | What the CS learns                                                                                                                                                                                                                                                                                  |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Payload upload (7.3 step 3)         | Number of new records in the batch and upload time. Storage rids are random and unlinked to vehicles and handles                                                                                                                                                                                    |
| Index upload (7.3 step 4)           | index_id, every entry's label and ciphertext (random-looking until a token arrives, fixed width), the I2 entry count and hence n exactly, the I1 entry count in remote mode, time                                                                                                                   |
| Tombstones per batch                | n minus the number of new payloads = the number of deletions in that batch. A batch with no payload upload is all tombstones. Which records were deleted stays hidden until consolidation                                                                                                           |
| Query routing                       | route = all: that a query happened. route = scoped: which indexes were selected, hence the rough time window                                                                                                                                                                                        |
| Indexes with no match (both modes)  | Which indexes had no tuple in \[lo, hi\]: skipped in local mode; an empty response to the random token in remote mode                                                                                                                                                                               |
| I1 token and response (remote mode) | Node-level search pattern on TDAG1; padded list length; which I1 entries were returned                                                                                                                                                                                                              |
| I2 token and response               | Node-level search pattern on TDAG2 (repeated node = repeated token until the index is merged); padded list length, a power of x; which I2 entries were returned                                                                                                                                     |
| Payload fetch                       | The set of rids requested: with all_l2, every rid in the returned lists, including false positives and dummy rids. Also which of them it no longer holds: possible under immediate_purge, and when a query outlives snapshot_timeout_s and cleanup has already deleted what it fetches              |
| Delete                              | Nothing at delete time, unless immediate_purge is on: then which rid was deleted and when                                                                                                                                                                                                           |
| Consolidation                       | Old index_ids downloaded, new index_id uploaded, sizes, the purge set of rids (the deleted records), timing. New index content is unlinkable to old content: fresh key, shuffled lists, fresh labels. A retried merge is visible, and so are payloads rekeyed by a failed attempt and purged unused |
| Consolidation with rekey_payloads   | Which records in the merged indexes were pending deletion: their payloads are neither downloaded nor rekeyed. The purge set would reveal most of them later anyway                                                                                                                                  |

**Formal leakage, per index** (following TODS Sec. 6.3 for SRC-i1, local mode):

- L1 = (n, M2, entry count of I2), plus m and the I1 entry count in remote mode.
- L2 for each query = (search pattern over TDAG2 node aliases; access pattern = the padded multiset of entries of the returned node, linked to rids at fetch). Remote mode adds the TDAG1 node alias, the I1 access pattern and the link between the TDAG1 node and the TDAG2 node, as in TODS.

**Known caveats.**

- **Order reconstruction.** A TDAG2 node is a contiguous run of value-sorted positions, and the fetch reveals its rids. Over many queries the CS can rebuild the value order of records inside an index. This is the main attack to evaluate (Section 12).
- **Stable rids.** Storage rids do not change at consolidation unless rekey_payloads is on, so knowledge built from earlier fetches survives a merge. Fresh index keys reset token linkage and index content, not this.
- **Empty indexes.** In both I1 modes the CS learns which indexes had no match. With scoped routing and small batches, this is coarse information about each batch's speed distribution. Hiding it needs real dummy queries that look like real ones (Section 13).
- **Deletion counts and timing.** The CS learns how many deletions each batch holds, and with rekeying, which merged records were pending deletion.

## 11. Implementation guardrails

These rules are part of the spec; code that breaks one is wrong even if the tests pass.

- Never send MK_idx, MK_pay, K_X, any subkey or any K_rid to the CS. The CS receives tokens and ciphertext only. Handles never leave the PCS-to-DO channel.
- Never reuse a (key, nonce) pair. Dictionary nonces come from labels checked for uniqueness (6.3); payload keys are used once (Section 4). Persist ciphertext before upload, so a retry re-sends the same bytes instead of encrypting again.
- Always bind associated data: AD = label for dictionary values, AD = rid for payloads.
- Fixed-width encodings everywhere; pad before encrypting; compare tags in constant time (the AEAD library does this).
- Handles, rids, index_ids and all shuffles use the OS CSPRNG. Never derive a rid from vid, ts, a or the handle.
- Clamp a to \[0, m) and validate ts and data length before a tuple enters the buffer.
- Upload payloads before the index that points to them; delete payloads and old indexes only after the manifest no longer references them and no query snapshot needs them.
- Manifest, directory and rid changes after a build or merge happen in one transaction; queries use a snapshot.
- Log every index_id before its upload starts, so recovery can find orphans.
- Do not log tokens, plaintext tuples or payloads at the PCS outside a debug build.
- Keep cryptographic code in one module with a small interface, so the primitives can be swapped and audited in one place.
- Determinism for tests: a seed option may replace the CSPRNG in test builds only; production builds refuse it.

## 12. Test plan and evaluation

The implementation is done when every test below passes in both I1 modes and both routing modes; the evaluation then measures cost and attack success on the CS trace.

**Correctness tests**

1. The worked example in Section 9, in local and remote mode.
2. TDAG: for M up to 64, every node from covers(p, M) contains p and there are at most 2H of them; src(lo, hi, M) equals the smallest containing node found by brute force over all ranges, and its size is at most 4R.
3. Property test against a plaintext oracle: random datasets, interleaved inserts, deletes, batch builds and consolidations, random \[lo, hi\] and time windows. The query result always equals the oracle.
4. Deletion: delete while in the buffer; after the build; then consolidate; delete twice; INS and DEL in indexes at different levels. A deleted record never appears and never comes back.
5. Padding: every stored list length is a power of x; dummies never reach a result.
6. Integrity: a modified CS value or payload produces an integrity error, not a wrong result. A forced label-prefix collision (test hook) triggers a rebuild.
7. Trace: replaying a workload produces a CS trace whose keys and types are only those of Section 8. No workload vid bytes, data bytes or encoded tuples appear in it (raw, hex or base64), and no numeric field equals a record ts. Small speed values are not searched for, since they collide with sizes by chance.
8. Recovery: a crash injected after the payload upload, after the index upload, after the manifest commit, and partway through old-index deletion and purge, for builds and merges, with rekeying on and off. After restart the state meets the condition at the end of 7.6. Also a direct test of recovery: an index the PCS logged but never committed is deleted from the CS.
9. Concurrency: queries running during a build or a merge return the oracle result.

**Evaluation metrics**

- Storage: I2 bytes per tuple versus n; ratio of index bytes to payload bytes.
- Cost: batch build time versus n; merge time per level; amortised ingest cost per record.
- Query latency versus range size R, number of active indexes and n, split into PCS crypto, CS search and network.
- Fetch overhead: payloads fetched divided by true results, versus R and data skew.
- Trade-offs: Delta (freshness) versus query cost; local versus remote I1; route all versus scoped.
- Attacks: success of order and value reconstruction from the CS trace versus number of queries (Kellaris et al. CCS 2016; Lacharité, Minaud and Paterson S&P 2018; Grubbs et al. CCS 2018), with and without rekey_payloads.

**Data.** A synthetic speed generator with a mixture per road type (urban, highway with peaks near speed limits, congestion near 0) and adjustable skew, plus a CSV loader for real traces.

## 13. Out of scope, Phase 2 hooks and open items

Phase 1 leaves out edges, verification and multiple attributes, but keeps four hooks so edges can be added without changing the protocol.

**Out of scope in Phase 1:** edge nodes; result verification against a CS that omits entries; oblivious storage; multiple range attributes and spatio-temporal queries; malicious DOs.

**Hooks kept for Phase 2:**

- The PCS-to-CS storage API (Section 8): an edge node implements the same seven calls.
- A tier field in each manifest entry (always `cloud` in Phase 1), so routing can later choose edge or cloud per index.
- One key and one index_id per index, so an index can live on any tier.
- PCS-assigned rids, so the store that holds a payload never learns which vehicle it belongs to.

**Open items:**

- [ ] Hiding which indexes had no match. A random token does not work: it returns an empty list, while a real token never does. It needs a real token for a real node, with its payloads fetched, chosen so that these dummy queries match real ones in node level and response size
- [ ] Hiding the number of tombstones per batch, without decoy payloads that are never fetched and so become identifiable
- [ ] Rekeying DELETE_PENDING records too (with their tombstones), if the attack results show the rekey deletion leak matters
- [ ] Choice of Delta, s and x by experiment
- [ ] Whether to compare SRC-i2 (TODS Sec. 6.4) as a third mode
- [ ] When rekey_payloads is worth its bandwidth, based on the attack results
- [ ] Verifiable results (an authenticated count per node is one candidate)
- [ ] Retention: maximum age of records before forced deletion

## 14. Change log

v0.1.1 brings the spec in line with the code after milestones M0 to M5. Numbers refer to entries in the repository's QUESTIONS.md.

| Version | Change                                                                                                                                                                                                            | Sections                  |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| v0.1.1  | Stable handle for the DO, separate from the storage rid, so rekeyed records can still be deleted (#25)                                                                                                            | 1, 2, 5, 7.1, 7.2, 7.5, 8 |
| v0.1.1  | Rekey deletes old payloads only after the manifest switch (#6); cancelled records leave the directory in the same commit (#24)                                                                                    | 7.5                       |
| v0.1.1  | A delete of a record in the closing buffer writes a tombstone (#8); immediate_purge for it waits for the batch commit (#22)                                                                                       | 7.2                       |
| v0.1.1  | `src` checks one candidate per level; the second was unreachable (#18)                                                                                                                                            | 6.2                       |
| v0.1.1  | Dummy rids come from INS tuples whenever the index has any (#10)                                                                                                                                                  | 6.5                       |
| v0.1.1  | Persisted ciphertext and an upload log; startup recovery (#5); cleanup waits for query snapshots, with a timeout (#7, #17)                                                                                        | 2, 7.3, 7.4, 7.5, 7.6     |
| v0.1.1  | Maintenance lock shared by deletes and build and merge commits (#9)                                                                                                                                               | 2, 7.2, 7.5               |
| v0.1.1  | Leakage: labels, ciphertexts and missing payloads (#20); empty indexes in both modes (#21); tombstones per batch (#23); pending deletions under rekeying (#26)                                                    | 10, 13                    |
| v0.1.1  | Trace fields and the rule that everything the CS sees is traced (#19); how test 7 is judged (#13)                                                                                                                 | 8, 12                     |
| v0.1.1  | Payload header layout (#2), KDF conventions (#3), scrypt for sealing master keys (#4), bearer-token transport (#14), T_late, T_skew and max_data_len in the parameter table (#16), worked-example tie order (#15) | 3, 4, 5, 9                |
| v0.1    | First Phase 1 specification                                                                                                                                                                                       | All                       |

After M6: recovery covers only orphans the PCS logged, with no index-listing call (#27); force_consolidate runs the normal merge (#28); the scheduler runs cleanup every Delta. Sections 7.6 and 8.

After the v0.1.1 code check: measured directory size (#34); test 8 asks for the logged-orphan test (#35); index_id is drawn after the payload upload (#36); interrupted purges of indexed records are not retried, while purges queued in a batch commit are (#37, #40); retried merges and missing payloads after a snapshot timeout listed as leakage (#38, #39). Sections 2, 7.2, 7.3, 7.5, 10 and 12.
