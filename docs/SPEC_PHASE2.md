# Range-SSE Phase 2 Protocol Specification (v0.1.6)

Nov 21, 2026 · @Saran Prithvick

## 1. Scope

This spec adds edge-assisted ingest and location-scoped queries to the Phase 1 system. It specifies only what changes. Every rule of the Phase 1 spec v0.1.1 (the repository's `docs/SPEC.md`) still holds unless a section here replaces it. References such as "P1 §7.5" point to that spec.

It turns the Phase 2 design note into implementable detail, with one refinement: acks are encrypted under a per-envelope key chosen by the vehicle, rather than signed by the PCS. A signed ack would show the RSU the vid and handle; an encrypted one shows nothing, and is still authentic, because only the PCS can learn that key.

**What Phase 2 adds**

- Vehicles seal records to the PCS and send them through untrusted RSUs (Sections 5 to 7).
- Each index holds one RSU's records, and merges stay within that RSU (Section 7.4).
- Queries name a point and a radius. The PCS reads the buffers of RSUs in range when the window reaches the present (Section 8).

**Unchanged from Phase 1:** the index structures, cryptographic index keys, cloud storage API, query core, consolidation algorithm, and leakage rows (P1 §4, §6, §7.3 to §7.6, §8, §10).

## 2. Parties and trust model

The PCS is still the only key holder. RSUs and vehicles are new, and neither is trusted with data.

| Party | Trust | Holds |
| --- | --- | --- |
| Vehicle | Authenticated by its Ed25519 key; may send false records | Its own signing key; the PCS's HPKE public key; its seq counter and last record hash |
| RSU | Honest-but-curious for privacy; may drop, delay, replay or withhold envelopes | Opaque envelopes and acks; a bearer token for the PCS |
| PCS | Fully trusted | Phase 1 state, plus the vehicle registry, RSU registry, ingest table, per-region staging buffers and alarm log |
| Cloud (CS) | Honest-but-curious, as in Phase 1 | As in Phase 1 |
| DU | Authenticated; holds no keys | Its query results |

**Assumptions:** RSUs and the CS do not collude. All links other than vehicle to RSU use TLS 1.3 with bearer tokens, as in P1 §4. Radio-layer identifiers between a vehicle and an RSU are out of scope.

## 3. Parameters

New parameters, all in the PCS config except T and n\_flush, which are RSU config. The P1 §3 parameters keep their meaning; Delta, B\_max and s apply per region. Also new: build\_workers, the number of regions that may build at once (default 1, #55). The PCS refuses a config with B\_max < n\_min or k\_min > n\_min (#54).

| Name | Meaning | Default |
| --- | --- | --- |
| T, n\_flush | RSU flushes every T seconds, or at n\_flush envelopes | 10 s, 256 |
| flush\_timeout | RSU resends an unacknowledged flush after this long, with the same flush\_id | 30 s |
| n\_min | Fewest tuples in any index | 256 |
| k\_min | Fewest distinct vehicles in any index | 10 |
| A | Vehicle resends a record through another RSU if no ack arrives in this time | 30 s |
| L | A query reads RSU buffers if t2 ≥ now − L | T + A = 40 s |
| G | A sequence gap open longer than this raises an alarm | 10 min |
| r\_max | Largest query radius | 2,000 m |
| fetch\_timeout | How long a query waits for one RSU's fetch\_unsent | 2 s |
| ack\_retention | How long an RSU keeps an ack for its vehicle to collect | 10 min |
| P\_env | Envelope plaintext size | 1,184 bytes |
| W\_env | Envelope wire size: 32 + P\_env + 16 | 1,232 bytes |

## 4. Keys, primitives and registries

The PCS gains one HPKE key pair; each vehicle has one Ed25519 key pair. All Phase 1 keys are unchanged.

**Primitives**

- **HPKE** (RFC 9180), base mode, suite DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM (KEM 0x0020, KDF 0x0001, AEAD 0x0002), info = `rangesse-env-v1`, empty AAD. Use a maintained library that passes the RFC 9180 test vectors for this suite. Do not implement HPKE by hand.
- **Signatures:** Ed25519 (the `cryptography` package).
- **Hashes:** SHA-256.
- **Ack encryption:** AES-256-GCM under the per-envelope key k\_ack (Section 5.2).

**PCS keys:** the HPKE private key is sealed at rest exactly like the master keys (P1 §4), in the Phase 1 sealed-file format, in its own file with magic RSHK1 (#54). The public key is distributed to vehicles out of band.

**Vehicle registry** (PCS): vid (8 bytes) → (Ed25519 public key, status ACTIVE or REVOKED, registered\_at). Revoking sets REVOKED; every later envelope from that vid is rejected. Records already ingested are kept unless deleted.

**RSU registry** (PCS): rsu\_id (uint32) → (address, latitude, longitude, coverage radius in metres, region\_id, hash of the RSU's bearer token). Each RSU also has its own fetch token, which the PCS presents only to that RSU. The PCS keeps an rsu\_id → fetch token map in a separate secret file, not in the registry, and each RSU stores only the hash of its own (#62, #67). A compromised RSU therefore cannot read other RSUs' buffers. In Phase 2 every RSU has its own region, region\_id = rsu\_id, but the code must read region\_id from this table and never assume the two are equal.

## 5. Encodings

All integers are big-endian, and every message on the vehicle–RSU–PCS path has a fixed size, so sizes reveal nothing.

### 5.1 Envelope plaintext (P\_env = 1,184 bytes)

| Offset | Field | Bytes | Notes |
| --- | --- | --- | --- |
| 0 | type | 1 | 0x01 RECORD, 0x02 DELETE |
| 1 | vid | 8 | Vehicle id |
| 9 | seq | 8 | uint64, per vehicle, starts at 1, +1 per envelope of either type |
| 17 | rsu\_id | 4 | uint32, the RSU this copy is sent to |
| 21 | ts | 8 | int64 Unix ms: event time (RECORD) or request time (DELETE) |
| 29 | speed | 2 | uint16 km/h; 0 for DELETE |
| 31 | prev\_hash | 32 | record\_hash of seq − 1 from this vehicle; zeros when seq = 1 |
| 63 | k\_ack | 32 | Fresh random key for the ack of this copy |
| 95 | data\_len | 4 | uint32, at most 992 |
| 99 | data | 992 | RECORD: the record data. DELETE: the 16-byte handle to delete. Zero-padded |
| 1,091 | reserved | 29 | Zeros |
| 1,120 | sig | 64 | Ed25519 over `rangesse-env-sig-v1` ‖ bytes 0 to 1,119 |

**record\_hash** = SHA-256(`rangesse-chain-v1` ‖ type ‖ vid ‖ seq ‖ ts ‖ speed ‖ data\_len ‖ data). It leaves out rsu\_id and k\_ack, so re-sending the same record through another RSU keeps the chain intact.

**Wire envelope** (W\_env = 1,232 bytes) = HPKE enc (32) ‖ HPKE ciphertext (1,200). Its digest d = SHA-256(wire envelope) names it in flushes and acks.

**Resending:** a vehicle that gets no ack within A seals the same record again, with the same type, seq, ts, speed, data and prev\_hash, but a new rsu\_id and a new k\_ack, and sends it to another RSU. An ack it cannot decrypt counts as no ack. After max\_resends resends (default 3, so at most 4 copies in total) it stops and reports the record as undelivered.

### 5.2 Ack

Ack plaintext (33 bytes): status (1) ‖ vid (8) ‖ seq (8) ‖ handle (16).

| status | Meaning | handle |
| --- | --- | --- |
| 0 ACCEPTED | Record ingested | The new handle |
| 1 DUPLICATE | (vid, seq) already ingested | The original handle |
| 2 DELETED | Delete applied | The deleted handle |
| 3 DELETE\_REFUSED | Unknown handle, handle not owned by this vid, or already deleted | Zeros |
| 4 REJECTED | Opened and signed correctly, but failed a content check (ts window, data\_len, chain break) | Zeros |

Ack wire (93 bytes) = d (32) ‖ nonce (12, random) ‖ AES-256-GCM(k\_ack, ack plaintext, AD = d) (49). Only the vehicle that chose k\_ack can read the ack, and only the PCS, which opened the envelope, can produce it. An envelope that cannot be opened, has an unregistered or revoked vid, carries a bad signature, or fails the origin check gets a dummy ack instead: its digest followed by 61 random bytes. A real ack is AES-GCM output and also looks random, so the RSU cannot tell the two apart, and every envelope in a flush gets exactly one ack. The PCS logs the refusal (#57).

### 5.3 Payload and directory

- **Payload** (P1 §5): the 10 reserved header bytes become seq (8) followed by 2 zero bytes. Nothing else changes.
- **Directory** (P1 §2): add vid, seq, rsu\_id (the forwarding RSU) and region\_id. (vid, seq) is unique, and the directory can be looked up by rid as well as by handle.
- **Chain table** (PCS): (vid, seq) → record\_hash, for every ingested envelope of either type.
- **Expectations** (PCS): (vid, seq) → the prev\_hash that seq − 1 must have, kept while seq − 1 is missing.
- **Gaps** (PCS): (vid, missing seq, opened\_at, alarmed).

## 6. RSU behaviour

An RSU stores and forwards opaque, fixed-size envelopes and acks, and never parses them.

**State:** envelopes (digest, bytes, arrival time, flush\_id or none) and acks (digest, bytes, expiry).

**Rules**

1. **Submit:** accept a body of exactly W\_env bytes, otherwise reject it. Store it unless its digest is already held. Answer with the digest.
2. **Flush:** every T, or when n\_flush envelopes are waiting, take the waiting envelopes, give them a fresh random 16-byte flush\_id, and send them to the PCS in random order. Envelopes that arrive during a flush wait for the next one.
3. **Flush acknowledged:** the PCS answers with one ack per envelope it could ack. Delete the envelopes of that flush at once, and store each ack by digest until ack\_retention passes. At most one flush is unacknowledged at a time; new arrivals wait for the next flush (#49).
4. **Flush not acknowledged:** after flush\_timeout, send the same flush\_id with the same envelopes again. The PCS handles this idempotently (Section 7.1).
5. **Ack collection:** a vehicle asks for the ack of a digest and gets the 93-byte ack, or "not yet".
6. **fetch\_unsent:** the PCS asks for every envelope still held, both waiting and in an unacknowledged flush. The RSU returns all of them in random order. It may not filter or select.

**RSU trace:** like the cloud's trace in Phase 1, the RSU logs everything it sees, one JSON line per event: time, event (submit, ack\_request, flush\_sent, flush\_acked, flush\_failed, fetch\_unsent), the digests involved, counts, sizes, and, in simulation, the submitting vehicle's session id. This trace is the RSU's adversary view, and it is checked against Section 11.

## 7. PCS ingest and batching

The PCS accepts flushes from RSUs, checks every envelope, records the result durably, and only then answers with acks. Records are staged per region, and a region's batch is indexed only when it meets n\_min and k\_min.

### 7.1 Flush handling

1. Authenticate the RSU by its bearer token; this fixes the forwarding rsu\_id.
2. If (rsu\_id, flush\_id) was already handled, return the stored acks and stop; retried flushes are idempotent. A flush whose body names a different rsu\_id from the token's RSU is rejected whole (#53).
3. Process every envelope as in 7.2, in the order received.
4. In one transaction, commit the ingest results, the chain, expectation and gap updates, the flush\_id and its acks. Then answer the RSU. No ack is ever sent before its record is durable.

### 7.2 Envelope processing

1. **Open:** the body must be W\_env bytes and HPKE must open it. Otherwise log `OPEN_FAILED`; dummy ack.
2. **Authenticate:** vid must be registered and ACTIVE, and sig must verify under its key. Otherwise log `AUTH_FAILED`; dummy ack.
3. **Format:** type is RECORD or DELETE, data\_len ≤ 992, reserved bytes and data padding are zero, and a DELETE has data\_len = 16 and speed = 0 (#52). Otherwise ack REJECTED.
4. **Origin:** rsu\_id must equal the forwarding RSU. Otherwise raise alarm `RSU_MISMATCH`; dummy ack.
5. **Duplicate:** if (vid, seq) is in the chain table with the same record\_hash, re-send the stored ack and stop: with status DUPLICATE and the original handle if the stored status was ACCEPTED, otherwise with the stored status unchanged (#45). With a different record\_hash, raise alarm `EQUIVOCATION` (the vehicle signed two contents for one seq) and ack REJECTED.
6. **Chain:**
   1. If seq > 1 and (vid, seq − 1) is in the chain table, prev\_hash must equal its record\_hash. Otherwise raise alarm `CHAIN_BREAK` and ack REJECTED.
   2. If (vid, seq − 1) is missing, store the expectation (vid, seq) → prev\_hash, and open a gap for every missing seq between the vehicle's highest seq and this one. More than 1,024 missing seqs: raise alarm `GAP_TOO_LARGE` and ack REJECTED.
   3. If an expectation exists for (vid, seq + 1), this record's record\_hash must match it. Otherwise raise alarm `CHAIN_BREAK`; the envelope is still processed.
   4. Close the gap for (vid, seq) if one is open. After reset\_vehicle\_chain(vid, next\_seq), an envelope with seq < next\_seq that was never ingested is acked REJECTED and not recorded (#60).
7. **RECORD content:** ts within \[now − T\_late, now + T\_skew\]. Otherwise ack REJECTED. Clamp speed as in P1 §7.1.
8. **Apply:**
   - RECORD: assign handle and rid (P1 §7.1). Write the directory entry with vid, seq and region\_id = the region of the forwarding RSU. Append the tuple and payload to that region's staging buffer. Ack ACCEPTED with the handle.
   - DELETE: run 9.1. Ack DELETED or DELETE\_REFUSED.
9. **Record:** write (vid, seq) → record\_hash and the ack plaintext to the chain table. A rejection from step 3, 6.1 or 7 is recorded too, so the chain continues past it, but only if (vid, seq) is new. An existing entry is never overwritten, so EQUIVOCATION leaves the first record in place. GAP\_TOO\_LARGE is not recorded: the vehicle stays blocked until the operator runs reset\_vehicle\_chain (#46).

**Gap alarms:** a background task raises `GAP_TIMEOUT` (vid, seq, and the RSUs that forwarded the neighbouring seqs) for any gap open longer than G. Every alarm goes to an alarm log that admin can read.

### 7.3 Batching

The PCS keeps one staging buffer per region; it is the P1 open buffer, split by region. Every second the scheduler checks each region (#47, #56):

- A prefix of the buffer **qualifies** if it holds at least n\_min tuples from at least k\_min distinct vids. A tombstone counts as the vid of the record it deletes.
- The **chunk** is the oldest min(B\_max, all) tuples, extended to the shortest qualifying prefix when that prefix is longer. B\_max is therefore a soft cap.
- The region **builds** the chunk when the chunk qualifies and either Delta has passed since the region's last build (since its first staged tuple, if it has never built) or the buffer holds at least B\_max tuples.
- If the buffer holds B\_max tuples or more and no prefix qualifies (for example, one vehicle flooding a quiet RSU), raise alarm `STAGING_OVERFLOW` once for that region until it clears.
- force\_batch, the B\_max trigger and every other path use this same rule. force\_batch skips only the timing condition (#58). No path may build a chunk that does not qualify. Each region's last-build time is stored in the PCS database, so the Delta timer survives a restart (#61).

When the thresholds are met, this is the Phase 1 rule exactly.

Up to build\_workers regions' dictionaries are built at the same time, in a process pool. Choosing chunks, sealing and uploading payloads, uploading dictionaries and committing stay in the main process, one region at a time. Each region has its own closing buffer and build lock, and a build pass takes the locks in region-id order (#55, #65).

The build is P1 §7.3 with region\_id added to the manifest entry.

**Invariant (tested):** every index on the cloud has at least n\_min tuples from at least k\_min distinct vids.

### 7.4 Consolidation

P1 §7.5, applied per region. Only indexes with the same region\_id are merged, and the threshold s applies per region and level.

**Cancellation is optional (#59).** After P1 §7.5 step 4, check whether the surviving tuples qualify (7.3). If they do, cancel and purge as in P1. If they do not, cancel nothing in this merge: keep every INS and DEL pair in the merged index and leave the purge set empty. Delete-wins still hides those records from every query. The merged index then qualifies, because it is the union of qualifying indexes with nothing removed, and the cloud sees an ordinary merge. Deleted payloads stay on the cloud until a later merge can cancel them, unless immediate\_purge removed them already.

## 8. Query

The PCS maps the point and radius to a set of RSUs, searches only their regions' indexes and staging buffers, and reads their unsent buffers when the window reaches the present. The search itself is the Phase 1 query core.

**Input:** lo, hi (0 ≤ lo ≤ hi < m); t1, t2 (optional, unbounded if absent); lat, lon; r in metres (0 < r ≤ r\_max); fields ⊆ {vid, ts, speed, rsu\_id, data}, all by default.

**Output:** rows with the requested fields; incomplete\_rsus, the RSUs whose buffers could not be read in time; as\_of, the PCS time of the snapshot.

**Steps**

1. Authenticate the DU, check the ACL, and validate the input.
2. **RSU selection:** S = every RSU with haversine distance from (lat, lon) to the RSU ≤ r + its coverage radius. R = the region\_ids of S. If S is empty, return no rows and send nothing. If any RSU in S has no address in the registry, answer 501, whether or not the window reaches the present (#62).
3. **Unsent records first:** if t2 ≥ now − L, call fetch\_unsent on every RSU in S in parallel, waiting at most fetch\_timeout for each. For each returned envelope, run 7.2 steps 1 to 4 (the origin check uses the RSU being read) and the RECORD content check, but change no state and send no ack. Keep RECORDs as candidate tuples carrying (vid, seq), and DELETEs as (vid, handle). List RSUs that time out in incomplete\_rsus. Reading the RSUs before taking the snapshot means an envelope missing from the fetch was acknowledged earlier, so it is already in the snapshot (#42).
4. **Snapshot:** the manifest, the staging and closing buffers of R (P1 §7.4 step 2), and the chain table.
5. **Index selection:** indexes whose region\_id is in R, then P1 routing (route = scoped or all) within those.
6. **Search:** the P1 query core (§7.4 step 3) on the selected indexes, then a scan of the staging and closing buffers of R and of the RECORD candidates from step 3, all with the filters lo ≤ a ≤ hi and t1 ≤ ts ≤ t2. The filters apply to RECORDs only; unsent DELETEs are kept for step 7 (#44).
7. **Combine:**
   1. Drop every unsent candidate, RECORD or DELETE, whose (vid, seq) is in the chain table snapshot: that envelope was already processed, and its outcome is in the snapshot (#43). So a record's RSU is always the one that forwarded the copy that was ingested.
   2. Delete-wins on rid, as in P1.
   3. An unsent DELETE whose handle belongs to the same vid in the directory also removes that record.
   4. Deduplicate by (vid, seq), keeping the copy that has a rid (indexed or staged) over an unsent copy.
8. **Fetch and return:** fetch and decrypt payloads for index results (P1 §7.4 steps 6 and 7). Staged and unsent records are already plaintext. Fill rsu\_id from the directory, or for unsent records from the RSU they were read from; when several RSUs hold unsent copies of the same record, use the lowest rsu\_id (#63). Project the requested fields.

## 9. Deletion and recovery

### 9.1 Deletion

The Phase 1 delete (P1 §7.2) is reused; Phase 2 adds who may call it and where the tombstone goes.

- **Vehicle deletes** arrive as DELETE envelopes through any RSU. The handle must exist in the directory, belong to the envelope's vid, and be LIVE. Then P1 §7.2 runs under the maintenance lock and the ack says DELETED. Otherwise nothing changes and the ack says DELETE\_REFUSED.
- **Operator deletes** use the Phase 1 admin delete by handle, plus a new delete\_by\_vid that deletes every live record of one vehicle (for example, after revocation).
- **Tombstones** go to the staging buffer of the record's own region\_id from the directory, not to the region of the RSU that carried the delete. They count towards n\_min, and towards k\_min under the record's vid.
- Vehicles have no direct channel to the PCS. Every vehicle message goes through an RSU.

### 9.2 Recovery

P1 §7.6 applies unchanged, and these are also durable:

- **PCS:** the flush log (flush\_ids and their acks), the per-region staging buffers, and the chain, expectation, gap and alarm tables. A retried flush after a PCS restart gets exactly the acks it would have got before.
- **RSU:** held envelopes and stored acks, in SQLite. An RSU restart loses nothing it has not been told it may delete.
- **Query-time reads of RSU buffers** change no state, so they need no recovery.

## 10. Interfaces

Four new interfaces, plus admin calls. The PCS-to-cloud storage API is unchanged (P1 §8).

| Caller → callee | Call | Input | Output | Auth |
| --- | --- | --- | --- | --- |
| Vehicle → RSU | submit | envelope, W\_env bytes | digest | None; no rate limiting in Phase 2 (#51) |
| Vehicle → RSU | get\_ack | digest | 93-byte ack, or not yet | None |
| RSU → PCS | flush | rsu\_id, flush\_id, list of envelopes | list of acks | RSU bearer token |
| PCS → RSU | fetch\_unsent | none | every held envelope, random order | PCS bearer token |
| DU → PCS | query | lo, hi, t1, t2, lat, lon, r, fields | rows, incomplete\_rsus, as\_of | DU bearer token, ACL |

**Admin** (loopback and token, as in P1): register\_vehicle (vid, public key), revoke\_vehicle (vid), register\_rsu (rsu\_id, address, lat, lon, coverage radius, region\_id; returns the RSU's flush token and the PCS's fetch token for that RSU), list\_alarms, delete\_by\_vid, reset\_vehicle\_chain (vid, next\_seq: sets the vehicle's expected next seq, closes its open gaps and expectations, and logs the reset as an alarm; #46), and the Phase 1 admin calls.

**Phase 1 interfaces kept for comparison:** the Phase 1 DO insert and the location-free query stay available behind a config flag, `direct_ingest`, off by default. They give E7 and E8 a Phase 1 baseline on the same code. When the flag is on, a Phase 1 query searches every region. Direct inserts go to one reserved region with no RSU and have no seq (NULL in the directory). The Phase 1 test suite runs with direct\_ingest on and n\_min = k\_min = 1 (#48).

## 11. Leakage and traces

The P1 §10 leakage rows all hold, per region. The table lists what is new; anything an RSU or the cloud observes that is not in P1 §10 or this table is a bug.

| Observer | Event | Learns |
| --- | --- | --- |
| RSU | submit | That a submission of fixed size arrived, when, and from which radio session |
| RSU | flush, flush ack | How many envelopes it forwarded, when, and how many acks came back |
| RSU | get\_ack | That a session asked for the ack of a digest, and whether one was there |
| RSU | fetch\_unsent | That a query with a window reaching the present selected it, and when |
| Cloud | index uploads | Each region's build rhythm |
| Cloud | merges | Which indexes share a region |
| Cloud | queries | Which regions each query touches |

An RSU also sees when a flush fails (the PCS was unreachable or refused it), and when the same envelope is submitted twice, which is a retry of the same copy. Because every envelope gets an ack, real or dummy, it cannot tell which envelopes the PCS refused (#57). An RSU never learns a vid, a handle, a speed, a timestamp, which of its envelopes matched a query, or whether an envelope is a RECORD or a DELETE. The cloud never learns a location, a vid or an rsu\_id.

**Formal leakage:** per index, P1 L1 and L2. For the cloud, add the region pattern: the partition of indexes into regions, the regions touched by each query, and the build times per region. For each RSU, the arrival times of submissions, flush sizes and times, and the times of fetch\_unsent.

**Traces and export**

- The cloud trace is unchanged.
- Each RSU writes its own trace (Section 6).
- The trace export (P1 M7) adds, per RSU, an adversary-view file built from that RSU's trace only.
- The ground truth adds region\_id per index, rsu\_id per record, and each query's point and r.
- Because Phase 2 assumes no collusion, RSU and cloud adversary files are never merged, except in an experiment explicitly labelled as a collusion experiment.

## 12. Guardrails

These add to P1 §11; code that breaks one is wrong even if its tests pass.

- HPKE comes from a maintained library that passes the RFC 9180 test vectors. No hand-rolled HPKE, KEM or key schedule.
- RSU code never imports the envelope or ack decoders, and never holds any key except its bearer token. A test checks the import.
- Nothing on the vehicle–RSU–PCS path varies in size: envelopes are W\_env bytes, acks 93 bytes.
- k\_ack is fresh from the CSPRNG for every copy of every envelope, including resends.
- No ack before the record is durable at the PCS.
- fetch\_unsent returns every held envelope. The PCS calls it exactly when 8 step 4 says, never depending on buffer content or earlier results.
- A query-time read of RSU buffers changes no PCS state.
- The batching rule (7.3) is the only path to building an index, and it always enforces n\_min and k\_min.
- Merges never mix region\_ids.
- region\_id always comes from the RSU registry or the directory, never from rsu\_id directly.

## 13. Simulation, tests and evaluation

Phase 2 is done when every test below passes in both I1 modes and both routing modes, and the evaluation produces E6 to E8 plus the extended trace export.

### 13.1 Simulation

- **Road layout:** a grid of RSUs (rows × columns, spacing 500 m, coverage radius 300 m by default, so neighbouring coverage overlaps), with road segments typed urban or highway.
- **Vehicles:** N vehicles move along the roads. Speeds come from the Phase 1 generator's mixture for the segment's road type. Each vehicle reports every report\_interval and sends to the nearest RSU in coverage, so it hands over as it moves.
- **Time:** simulated and accelerated, with fixed seeds, so tests are deterministic.
- **Faults:** an RSU can be set to drop a fraction of envelopes, delay flushes, replay old envelopes, withhold envelopes from fetch\_unsent, or forward another RSU's envelopes as its own.
- **Real data:** a CSV loader (vid, ts, lat, lon, speed) maps each row to the nearest RSU.

### 13.2 Tests

1. **Envelopes:** byte offsets of 5.1, fixed sizes, round trips; tampering, a bad signature, an unknown or revoked vid all rejected; no vid bytes visible in the wire envelope.
2. **HPKE:** RFC 9180 test vectors for the chosen suite.
3. **Acks:** only the holder of k\_ack can read one; a wrong key or wrong digest fails. Real and dummy acks are indistinguishable from the RSU side: same size, one per envelope, nothing the RSU can check.
4. **Chain:** in-order and out-of-order arrival, gaps opening and closing, GAP\_TIMEOUT after G, CHAIN\_BREAK, EQUIVOCATION, GAP\_TOO\_LARGE.
5. **Flushes:** a retried flush gets identical acks, including after a PCS crash mid-flush.
6. **Resends:** a record resent through a second RSU is ingested once, and both copies get the same handle.
7. **Batching invariant** (property test): no index ever has fewer than n\_min tuples or fewer than k\_min vids, including when one vehicle sends most of the traffic.
8. **Regions:** merges never mix region\_ids.
9. **Oracle** (property test): random layouts, vehicles, records, deletes, flush timings and queries, including windows reaching the present and records in transit. Every result equals a plaintext oracle over the records whose RSU is in S.
10. **fetch\_unsent pattern:** the same S and window always produce the same calls, whatever the buffers hold.
11. **RSU trace:** only the fields of Section 11, and no vid, handle, speed or timestamp bytes; RSU code imports no decoder (Section 12).
12. **Faulty RSUs:** every injected fault is either recovered or raises an alarm within G. Envelopes withheld from fetch\_unsent are missed by that query without notice, and are ingested later (#50). Losses after a vehicle's last transmission open no gap until it transmits again, and are counted separately (#64).
13. **Delete authorization:** another vehicle's handle is refused, and tombstones go to the record's own region.
14. **Recovery:** P1 test 8 extended with crashes during flush handling and batching.
15. **Unreachable RSU:** a query lists it in incomplete\_rsus and still returns everything else.

### 13.3 Evaluation

- **E6, freshness:** the age of the newest record a query can see, vs T. Staging memory per RSU vs traffic. Time to the first index at quiet RSUs, vs n\_min and k\_min.
- **E7, location queries:** latency vs r and the number of RSUs touched, against the `direct_ingest` single-partition baseline.
- **E8, ingest throughput:** records per second with 1, 2, 4 and 8 parallel per-region build workers, against Phase 1. Also the cost of opening and verifying one envelope.
- **Attack inputs:** the trace export of Section 11, for the attack evaluation that follows Phase 2.

## 14. Out of scope and open items

**Out of scope for Phase 2:** direct delivery of payloads to the DU; per-RSU n\_min and k\_min; grouping RSUs into larger regions (the region map supports it, but it is not evaluated); fine-grained location and multi-attribute indexes (Phase 3); radio-layer privacy; verifying cloud results; collusion between RSUs and the cloud; detecting records an RSU dropped after a vehicle's last transmission, which are detected only when that vehicle next transmits (#64).

**Open items**

- [ ] Retention period (deferred)
- [ ] n\_min and k\_min defaults, from E6 and the attack evaluation
- [ ] Which public trajectory dataset to use for real-data runs
- [ ] Report interval and fleet size for the simulation, chosen so that ingest stays within PCS throughput (E8)

## 15. Change log

| Version | Change | Sections |
| --- | --- | --- |
| v0.1.1 | Queries read RSU buffers before taking the snapshot (#42); unsent copies already in the chain table are dropped (#43); query filters apply to RECORDs only (#44) | 8 |
| v0.1.1 | Duplicate acks keep a non-accepted status (#45); which rejections the chain table records, and reset\_vehicle\_chain (#46); strict DELETE format (#52); flush idempotency per (rsu\_id, flush\_id) (#53) | 7.1, 7.2, 10 |
| v0.1.1 | Batching: qualifying prefix, soft B\_max cap, STAGING\_OVERFLOW alarm, one rule for every path (#47, #56); build\_workers (#55) | 3, 7.3 |
| v0.1.1 | RSU deletes flushed envelopes at ack; one unacknowledged flush at a time (#49) | 6 |
| v0.1.1 | direct\_ingest details (#48); no rate limiting (#51); RSHK1 key file and config checks (#54); withheld envelopes in test 12 (#50) | 3, 4, 10, 13 |
| v0.1 | First Phase 2 specification | All |

v0.1.2: dummy acks for refused envelopes, and max\_resends on the vehicle; §11 lists failed flushes and identical resubmissions (#57). Sections 5.1, 5.2, 7.2, 11 and 13.

v0.1.3: force\_batch skips only timing (#58); optional cancellation keeps merged indexes qualifying (#59); envelopes below a reset point (#60); Delta timers persisted (#61). Sections 7.2, 7.3 and 7.4.

v0.1.4: RSU addresses in the registry (#62); lowest rsu\_id for duplicate unsent copies (#63). Sections 4, 8 and 10.

v0.1.5: 501 when an RSU in range has no address (#62); tail losses detected on the vehicle's next transmission (#64). Sections 8, 13 and 14.

v0.1.6: build\_workers parallelises dictionary building only (#65); flush\_failed in the RSU trace (#66); per-RSU fetch tokens (#67). Sections 4, 6, 7.3 and 10.
