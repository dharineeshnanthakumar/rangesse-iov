# Security Analysis: Properties, Proof Sketches and Formal Model (v0.1.1)

Nov 27, 2026 · @Saran Prithvick

## 1. Scope

This document states what the system guarantees against untrusted edges and an untrusted cloud, argues each guarantee, and says which parts a ProVerif model checks mechanically and which are covered by tests and the attack evaluation. It refers to the Phase 1 spec v0.1.1 ("P1"), the Phase 2 spec v0.1.6 ("P2") and the attack evaluation spec v0.1.5.

The searchable-encryption core is not re-proved here. Its security is that of Logarithmic-SRC-i1 (Demertzis et al., TODS 2018); we state our leakage on top of it and show that the edge and the batching add only the leakage listed in Section 3.

## 2. Adversaries and assumptions

|   |   |   |
|---|---|---|
|Party|Model|Capabilities|
|RSU|Honest-but-curious for privacy; active for integrity|Sees everything it stores and forwards. May drop, delay, replay, reorder or inject envelopes, forward another RSU's envelopes as its own, withhold envelopes from fetch_unsent, and fake or withhold acks. Any number of RSUs may be malicious.|
|Cloud (CS)|Honest-but-curious|Stores indexes and payloads, answers searches, logs everything (P1).|
|Vehicle|Possibly malicious|Holds its own signing key. May report false values, sign two contents for one seq, or flood an RSU.|
|PCS|Trusted|The only key holder.|
|DU|Authenticated, holds no keys|Sees only its query results.|

**Assumptions:**

- RSUs do not collude with the cloud.
- RSU–PCS, PCS–cloud and DU–PCS links use TLS 1.3 with bearer tokens, and each RSU has its own flush and fetch tokens.
- Radio-layer identifiers are out of scope.

**Primitives and the properties assumed of them:**

- HPKE base mode, DHKEM(X25519) / HKDF-SHA256 / AES-256-GCM: IND-CCA2 (the RFC 9180 analysis by Alwen et al., 2021).
- Ed25519: existential unforgeability under chosen-message attack (EUF-CMA).
- AES-256-GCM: IND-CPA, and ciphertext integrity (INT-CTXT). Each ack key k_ack is used for one message only, so nonce reuse cannot occur.
- SHA-256: collision resistance. HMAC-SHA256: a PRF.
- Logarithmic-SRC-i1: adaptive security with leakage L1 (setup) and L2 (query), per index (P1 §10).

## 3. Leakage functions

**L_RSU, for each RSU:**

- the arrival time and radio session of each submission, and whether the same bytes were submitted before;
- the time and size of each flush, and whether it was acknowledged or failed;
- the time, session and digest of each ack request, and whether an ack was held;
- the times of fetch_unsent calls.

**L_CS, for the cloud:**

- per index, the Phase 1 leakage L1 and L2 (sizes, search and access pattern of the range covers);
- the region pattern: which indexes share a region, the build times per region, and which regions each query touches;
- consolidation events, as in Phase 1.

These are exactly the rows of P1 §10 and P2 §11. Anything an adversary observes beyond them is a bug.

## 4. Properties

|   |   |   |   |
|---|---|---|---|
|#|Property|Against|Kind|
|S1|RSU privacy|RSU|Simulation|
|S2|Record authenticity|RSU, other vehicles|Reduction|
|S3|Ack authenticity|RSU|Reduction|
|S4|No silent loss|RSU|Protocol argument|
|S5|Exactly-once ingest and equivocation detection|RSU, vehicle|Protocol argument|
|S6|Origin binding|RSU|Reduction|
|S7|Cloud privacy|Cloud|Simulation|
|S8|Crowd guarantee|Cloud|Invariant|

**S1. RSU privacy.** Everything an RSU sees can be simulated from L_RSU alone. In particular an RSU learns no vid, speed, timestamp, handle or ack status, cannot tell a RECORD from a DELETE, and cannot tell which of its envelopes the PCS refused or which matched a query.

**S2. Record authenticity.** If the PCS ingests a RECORD or DELETE under the vid of an honest vehicle, that vehicle signed exactly that content, including its seq, rsu_id, timestamp, speed, prev_hash and data.

**S3. Ack authenticity.** If an honest vehicle accepts an ack with some status and handle for a copy of an envelope, the PCS produced that ack for that copy, after committing the result durably.

**S4. No silent loss.** If an RSU drops or withholds a record from an honest vehicle, then either the vehicle gets no valid ack and resends the record through another RSU, or, once any later record of that vehicle is ingested, the PCS opens a gap and raises GAP_TIMEOUT within G. The exceptions are stated in Section 6.

**S5. Exactly-once ingest and equivocation detection.** Replays, retried flushes and resends through other RSUs produce one directory entry per (vid, seq). A vehicle that signs two different contents for one seq is detected (EQUIVOCATION), and a rewritten history is detected (CHAIN_BREAK).

**S6. Origin binding.** The rsu_id stored with a record is the RSU the vehicle addressed that copy to, and that RSU forwarded it. An RSU cannot present another RSU's envelopes as its own (RSU_MISMATCH) or read another RSU's buffer. Location attribution is therefore as reliable as the vehicle's own choice of RSU.

**S7. Cloud privacy.** Everything the cloud sees can be simulated from L_CS alone.

**S8. Crowd guarantee.** Every index the cloud ever receives, including merged ones, holds at least n_min tuples from at least k_min distinct vehicles.

## 5. Proof sketches

**S1 (hybrid argument).**

1. H0 is the real RSU view.
2. H1 replaces every honest envelope's ciphertext with an HPKE encryption of zeros of the same length. The PCS opens envelopes the RSU injects and answers with acks, so it acts as a decryption oracle; IND-CCA2 is what makes this step hold.
3. H2 replaces every real ack's ciphertext with random bytes. k_ack is now hidden inside a ciphertext of zeros, so AES-GCM's IND-CPA (pseudorandom ciphertexts) applies. A dummy ack is the digest followed by 61 random bytes, so real and dummy acks now have the same distribution, and every envelope gets exactly one (P2 §5.2).
4. In H2 every message is fixed-size random-looking bytes, and flushes are sent in random order. What remains is the timing, count and repetition information, which is L_RSU. The simulator generates H2 from L_RSU.

RECORD and DELETE envelopes have the same size and format, so the type is hidden too. Each step costs one advantage term, so the RSU's distinguishing advantage is at most q times the HPKE IND-CCA2 advantage plus q times the AES-GCM IND-CPA advantage, for q envelopes.

**S2 (reduction to EUF-CMA).** The signature covers bytes 0 to 1,119 of the envelope plaintext under a domain-separation prefix, which includes every field the PCS uses. Suppose the PCS ingests content under an honest vid that the vehicle never signed. The adversary then produced a valid Ed25519 signature on a new message, which breaks EUF-CMA. A modified ciphertext either fails to open (HPKE's AEAD integrity) or opens to a plaintext whose signature fails.

**S3 (reduction to INT-CTXT).** The ack is AES-GCM under k_ack with the envelope digest d as associated data. k_ack is fresh for every copy and travels only inside the HPKE ciphertext to the PCS, so by S1's first step the RSU does not know it. A valid ack the PCS did not produce would be a forgery against AES-GCM's ciphertext integrity. Binding d as associated data stops an ack for one copy being replayed for another, and status, vid, seq and handle sit inside the authenticated plaintext. The PCS sends no ack before its commit (P2 §7.1 step 4, guardrail in §12), so an accepted ack means the record is durable.

**S4 (protocol argument).** By S3 an RSU cannot fake an ack, so a dropped copy leaves the vehicle without a valid ack, and the vehicle resends through another RSU after A, up to max_resends times. If every copy is dropped, the vehicle's next ingested envelope has a higher seq. The PCS then finds seq − 1 missing, stores the expectation and opens a gap, and the gap task raises GAP_TIMEOUT, naming the RSUs that forwarded the neighbouring seqs, after G. The prev_hash chain makes the missing record's identity fixed, so a substituted record fails CHAIN_BREAK.

**S5 (protocol argument).** The chain table is keyed by (vid, seq). A second copy with the same record_hash gets the stored ack and changes nothing. A copy with a different record_hash raises EQUIVOCATION and leaves the first record in place. By S2, only the vehicle itself can produce two signed contents for one seq, so equivocation is attributable. Retried flushes are idempotent per (rsu_id, flush_id). Any rewrite of an earlier record breaks the hash chain unless SHA-256 collides.

**S6 (reduction to EUF-CMA plus authenticated channels).** rsu_id is a signed field (S2). The PCS learns the forwarding RSU from its TLS-protected, per-RSU bearer token and rejects an envelope whose signed rsu_id differs (RSU_MISMATCH, dummy ack). Each RSU's fetch token is presented only to that RSU, so a compromised RSU cannot read another's buffer.

**S7 (composition).** Each index is an independent Logarithmic-SRC-i1 instance under fresh keys, so a hybrid over indexes reduces the cloud's view to the per-index simulators of Demertzis et al., given L1 and L2 for each. Payloads are AES-GCM ciphertexts of fixed size. The directory, vids, rsu_ids, locations and plaintext buffers never leave the PCS. The only new information the cloud gets is the region pattern, which is listed in L_CS. The PCS reads RSU buffers directly at query time, never through the cloud.

**S8 (invariant).** There is one build path (P2 §7.3), and every route into it (the timer, B_max and force_batch) requires a qualifying prefix. Merges combine indexes of one region only. Cancellation happens only when the surviving tuples still qualify; otherwise the merged index is the union of qualifying indexes and qualifies itself (#59). The property test in P2 §13.2 test 7 checks the invariant on random workloads, including one vehicle flooding a quiet RSU.

## 6. What is not guaranteed

These limits are stated in the paper, and the measured ones are quantified by the attack evaluation.

|   |   |   |
|---|---|---|
|Limit|Why|Evidence or mitigation|
|Timing side channel at the RSU|L_RSU includes arrival times, so the dwell time of a vehicle in coverage reveals its speed. Encryption cannot hide this.|A6a: 5.9 ± 1.2 km/h mean error per visit, pooled over all RSUs, against 22.8 ± 1.0 km/h from guessing. A6b: one RSU learns the timing of about 26% of queries, exactly as the leakage function predicts. Mitigations (report jitter, dummy reports, fixed-rate reporting) are future work.|
|Cross-RSU linking|Possible only if RSUs collude.|A6c, labelled as a collusion experiment: colluding neighbours link a vehicle's sessions with 98–100% accuracy, against 72–95% at random, the gap growing with traffic. Non-collusion is therefore a load-bearing assumption.|
|Cloud leakage attacks|L1, L2 and the region pattern allow order recovery, value estimation and per-vehicle inference.|A1: order recovery reaches Kendall τ-b 0.31 ± 0.02 on the realistic workload with padding (0.51 without), and up to about 0.9 with uniform queries and no padding. A2: value estimates beat the prior median by at most about 5 km/h, and do worse than it in several settings. A3: per-vehicle speeding inference beats a fitted public-information baseline only in sparse areas at (1, 1), where indexes hold one vehicle (AUC 0.77 against 0.67), and gains nothing at (16, 3) or in busy areas. An attacker that knows which indexes are V's reaches AUC 0.93 at sparse (1, 1); k_min ≥ 3 removes that situation. Our attacker is a lower bound, not a proof of privacy. Higher n_min and k_min delay outsourcing in sparse areas (staged records stay searchable at the PCS meanwhile).|
|Availability|An RSU can drop everything. S4 detects this; it does not prevent it.|Alarms name the RSUs involved.|
|Freshness of the present window|An RSU can withhold envelopes from fetch_unsent; that query misses them without notice, and they are ingested later or caught by S4 (#50).|Stated as a limitation.|
|Tail loss|Records dropped after a vehicle's last transmission open no gap until it transmits again (#64).|Counted separately in tests.|
|False data from vehicles|Signatures give accountability, not truth.|Out of scope.|
|Flooding|No rate limiting (#51). A flooding vehicle can stall a quiet region's batching.|STAGING_OVERFLOW alarm.|
|Collusion, radio identifiers, a compromised PCS|Outside the model.|Future work.|

## 7. Formal model

**Tool:** ProVerif, in the Dolev–Yao model with unbounded sessions. The attacker controls the whole network between vehicles and the PCS, which is stronger than any set of RSUs. It is also given the signing keys of compromised vehicles and the bearer token of one compromised RSU.

**Abstractions:** HPKE as ideal public-key encryption, Ed25519 as an ideal signature, the ack as ideal authenticated encryption with associated data, SHA-256 as a free hash function.

**Queries:**

- **Q1 (secrecy):** the attacker never learns the speed, data or k_ack of an honest vehicle's envelope.
- **Q2 (record authenticity, S2):** PCSIngest(vid, seq, rsu, content) implies VehicleSend(vid, seq, rsu, content) for every honest vid.
- **Q3 (ack authenticity, S3):** VehicleAcceptAck(vid, seq, status, handle, k_ack) implies PCSAck with the same arguments, injectively.
- **Q4 (origin binding, S6):** PCSIngest with forwarder r implies VehicleSend addressed to r, even when the compromised RSU forwards honest RSUs' envelopes.
- **Q5 (optional, equivalence):** a real ack and a dummy ack are indistinguishable to the attacker, and so are a RECORD and a DELETE envelope. ProVerif may not terminate on these; if it does not, S1 rests on the proof sketch.

**Left to tests:** the chain, gap and alarm logic, exactly-once ingest, flush idempotency and the batching invariant all need counters and mutable state that ProVerif handles poorly. They are covered by P2 §13.2 tests 4 to 7 and 12 and by the property tests. Timing is covered by the attack evaluation.

**Results (ProVerif 2.05, SEC-M1):**

|   |   |
|---|---|
|Query|Result|
|Q1 secrecy of speed and k_ack|Proved|
|Q2 record authenticity|Proved|
|Q3 ack authenticity (injective)|Proved|
|Q4 origin binding, including through the compromised RSU|Proved|
|Q5 RECORD vs DELETE envelope|Proved (diff-equivalence)|
|Q5 real vs dummy ack|Cannot be proved: ProVerif reports only derivations with no matching trace, a known limit of diff-equivalence. S1 rests on the proof sketch (step H2) for this part.|

The whole model is checked in under a second. **Sanity checks:** ingest, ack acceptance and the origin-check failure are all reachable, so the model is not vacuous. With the origin check removed, Q4 fails with the expected attack: the compromised RSU captures an envelope addressed to the honest RSU and flushes it as its own, and the PCS records the wrong RSU. The check is therefore exactly what enforces S6.

## 8. Coverage

|   |   |   |   |
|---|---|---|---|
|Property|Argument|ProVerif|Tests and experiments|
|S1|Hybrid, IND-CCA2 + IND-CPA|Q1, Q5|Test 3 (dummy acks), test 11 (RSU trace fields)|
|S2|EUF-CMA|Q2|Test 1 (tampering, bad signature, revoked vid)|
|S3|INT-CTXT|Q3|Test 3 (wrong key or digest fails)|
|S4|Protocol|–|Tests 4 and 12 (faulty RSUs)|
|S5|Protocol|–|Tests 4, 5 and 6|
|S6|EUF-CMA + tokens|Q4|Test 12 (forwarding another RSU's envelopes)|
|S7|Composition with Demertzis et al.|–|Leakage tests against P1 §10; A1–A3|
|S8|Invariant|–|Test 7 (property test)|

## 9. Change log

v0.1: first version.

v0.1.1: ProVerif results added to Section 7.# Security Analysis: Properties, Proof Sketches and Formal Model (v0.1.1)

Nov 27, 2026 · @Saran Prithvick

## 1. Scope

This document states what the system guarantees against untrusted edges and an untrusted cloud, argues each guarantee, and says which parts a ProVerif model checks mechanically and which are covered by tests and the attack evaluation. It refers to the Phase 1 spec v0.1.1 ("P1"), the Phase 2 spec v0.1.6 ("P2") and the attack evaluation spec v0.1.5.

The searchable-encryption core is not re-proved here. Its security is that of Logarithmic-SRC-i1 (Demertzis et al., TODS 2018); we state our leakage on top of it and show that the edge and the batching add only the leakage listed in Section 3.

## 2. Adversaries and assumptions

|   |   |   |
|---|---|---|
|Party|Model|Capabilities|
|RSU|Honest-but-curious for privacy; active for integrity|Sees everything it stores and forwards. May drop, delay, replay, reorder or inject envelopes, forward another RSU's envelopes as its own, withhold envelopes from fetch_unsent, and fake or withhold acks. Any number of RSUs may be malicious.|
|Cloud (CS)|Honest-but-curious|Stores indexes and payloads, answers searches, logs everything (P1).|
|Vehicle|Possibly malicious|Holds its own signing key. May report false values, sign two contents for one seq, or flood an RSU.|
|PCS|Trusted|The only key holder.|
|DU|Authenticated, holds no keys|Sees only its query results.|

**Assumptions:**

- RSUs do not collude with the cloud.
- RSU–PCS, PCS–cloud and DU–PCS links use TLS 1.3 with bearer tokens, and each RSU has its own flush and fetch tokens.
- Radio-layer identifiers are out of scope.

**Primitives and the properties assumed of them:**

- HPKE base mode, DHKEM(X25519) / HKDF-SHA256 / AES-256-GCM: IND-CCA2 (the RFC 9180 analysis by Alwen et al., 2021).
- Ed25519: existential unforgeability under chosen-message attack (EUF-CMA).
- AES-256-GCM: IND-CPA, and ciphertext integrity (INT-CTXT). Each ack key k_ack is used for one message only, so nonce reuse cannot occur.
- SHA-256: collision resistance. HMAC-SHA256: a PRF.
- Logarithmic-SRC-i1: adaptive security with leakage L1 (setup) and L2 (query), per index (P1 §10).

## 3. Leakage functions

**L_RSU, for each RSU:**

- the arrival time and radio session of each submission, and whether the same bytes were submitted before;
- the time and size of each flush, and whether it was acknowledged or failed;
- the time, session and digest of each ack request, and whether an ack was held;
- the times of fetch_unsent calls.

**L_CS, for the cloud:**

- per index, the Phase 1 leakage L1 and L2 (sizes, search and access pattern of the range covers);
- the region pattern: which indexes share a region, the build times per region, and which regions each query touches;
- consolidation events, as in Phase 1.

These are exactly the rows of P1 §10 and P2 §11. Anything an adversary observes beyond them is a bug.

## 4. Properties

|   |   |   |   |
|---|---|---|---|
|#|Property|Against|Kind|
|S1|RSU privacy|RSU|Simulation|
|S2|Record authenticity|RSU, other vehicles|Reduction|
|S3|Ack authenticity|RSU|Reduction|
|S4|No silent loss|RSU|Protocol argument|
|S5|Exactly-once ingest and equivocation detection|RSU, vehicle|Protocol argument|
|S6|Origin binding|RSU|Reduction|
|S7|Cloud privacy|Cloud|Simulation|
|S8|Crowd guarantee|Cloud|Invariant|

**S1. RSU privacy.** Everything an RSU sees can be simulated from L_RSU alone. In particular an RSU learns no vid, speed, timestamp, handle or ack status, cannot tell a RECORD from a DELETE, and cannot tell which of its envelopes the PCS refused or which matched a query.

**S2. Record authenticity.** If the PCS ingests a RECORD or DELETE under the vid of an honest vehicle, that vehicle signed exactly that content, including its seq, rsu_id, timestamp, speed, prev_hash and data.

**S3. Ack authenticity.** If an honest vehicle accepts an ack with some status and handle for a copy of an envelope, the PCS produced that ack for that copy, after committing the result durably.

**S4. No silent loss.** If an RSU drops or withholds a record from an honest vehicle, then either the vehicle gets no valid ack and resends the record through another RSU, or, once any later record of that vehicle is ingested, the PCS opens a gap and raises GAP_TIMEOUT within G. The exceptions are stated in Section 6.

**S5. Exactly-once ingest and equivocation detection.** Replays, retried flushes and resends through other RSUs produce one directory entry per (vid, seq). A vehicle that signs two different contents for one seq is detected (EQUIVOCATION), and a rewritten history is detected (CHAIN_BREAK).

**S6. Origin binding.** The rsu_id stored with a record is the RSU the vehicle addressed that copy to, and that RSU forwarded it. An RSU cannot present another RSU's envelopes as its own (RSU_MISMATCH) or read another RSU's buffer. Location attribution is therefore as reliable as the vehicle's own choice of RSU.

**S7. Cloud privacy.** Everything the cloud sees can be simulated from L_CS alone.

**S8. Crowd guarantee.** Every index the cloud ever receives, including merged ones, holds at least n_min tuples from at least k_min distinct vehicles.

## 5. Proof sketches

**S1 (hybrid argument).**

1. H0 is the real RSU view.
2. H1 replaces every honest envelope's ciphertext with an HPKE encryption of zeros of the same length. The PCS opens envelopes the RSU injects and answers with acks, so it acts as a decryption oracle; IND-CCA2 is what makes this step hold.
3. H2 replaces every real ack's ciphertext with random bytes. k_ack is now hidden inside a ciphertext of zeros, so AES-GCM's IND-CPA (pseudorandom ciphertexts) applies. A dummy ack is the digest followed by 61 random bytes, so real and dummy acks now have the same distribution, and every envelope gets exactly one (P2 §5.2).
4. In H2 every message is fixed-size random-looking bytes, and flushes are sent in random order. What remains is the timing, count and repetition information, which is L_RSU. The simulator generates H2 from L_RSU.

RECORD and DELETE envelopes have the same size and format, so the type is hidden too. Each step costs one advantage term, so the RSU's distinguishing advantage is at most q times the HPKE IND-CCA2 advantage plus q times the AES-GCM IND-CPA advantage, for q envelopes.

**S2 (reduction to EUF-CMA).** The signature covers bytes 0 to 1,119 of the envelope plaintext under a domain-separation prefix, which includes every field the PCS uses. Suppose the PCS ingests content under an honest vid that the vehicle never signed. The adversary then produced a valid Ed25519 signature on a new message, which breaks EUF-CMA. A modified ciphertext either fails to open (HPKE's AEAD integrity) or opens to a plaintext whose signature fails.

**S3 (reduction to INT-CTXT).** The ack is AES-GCM under k_ack with the envelope digest d as associated data. k_ack is fresh for every copy and travels only inside the HPKE ciphertext to the PCS, so by S1's first step the RSU does not know it. A valid ack the PCS did not produce would be a forgery against AES-GCM's ciphertext integrity. Binding d as associated data stops an ack for one copy being replayed for another, and status, vid, seq and handle sit inside the authenticated plaintext. The PCS sends no ack before its commit (P2 §7.1 step 4, guardrail in §12), so an accepted ack means the record is durable.

**S4 (protocol argument).** By S3 an RSU cannot fake an ack, so a dropped copy leaves the vehicle without a valid ack, and the vehicle resends through another RSU after A, up to max_resends times. If every copy is dropped, the vehicle's next ingested envelope has a higher seq. The PCS then finds seq − 1 missing, stores the expectation and opens a gap, and the gap task raises GAP_TIMEOUT, naming the RSUs that forwarded the neighbouring seqs, after G. The prev_hash chain makes the missing record's identity fixed, so a substituted record fails CHAIN_BREAK.

**S5 (protocol argument).** The chain table is keyed by (vid, seq). A second copy with the same record_hash gets the stored ack and changes nothing. A copy with a different record_hash raises EQUIVOCATION and leaves the first record in place. By S2, only the vehicle itself can produce two signed contents for one seq, so equivocation is attributable. Retried flushes are idempotent per (rsu_id, flush_id). Any rewrite of an earlier record breaks the hash chain unless SHA-256 collides.

**S6 (reduction to EUF-CMA plus authenticated channels).** rsu_id is a signed field (S2). The PCS learns the forwarding RSU from its TLS-protected, per-RSU bearer token and rejects an envelope whose signed rsu_id differs (RSU_MISMATCH, dummy ack). Each RSU's fetch token is presented only to that RSU, so a compromised RSU cannot read another's buffer.

**S7 (composition).** Each index is an independent Logarithmic-SRC-i1 instance under fresh keys, so a hybrid over indexes reduces the cloud's view to the per-index simulators of Demertzis et al., given L1 and L2 for each. Payloads are AES-GCM ciphertexts of fixed size. The directory, vids, rsu_ids, locations and plaintext buffers never leave the PCS. The only new information the cloud gets is the region pattern, which is listed in L_CS. The PCS reads RSU buffers directly at query time, never through the cloud.

**S8 (invariant).** There is one build path (P2 §7.3), and every route into it (the timer, B_max and force_batch) requires a qualifying prefix. Merges combine indexes of one region only. Cancellation happens only when the surviving tuples still qualify; otherwise the merged index is the union of qualifying indexes and qualifies itself (#59). The property test in P2 §13.2 test 7 checks the invariant on random workloads, including one vehicle flooding a quiet RSU.

## 6. What is not guaranteed

These limits are stated in the paper, and the measured ones are quantified by the attack evaluation.

|   |   |   |
|---|---|---|
|Limit|Why|Evidence or mitigation|
|Timing side channel at the RSU|L_RSU includes arrival times, so the dwell time of a vehicle in coverage reveals its speed. Encryption cannot hide this.|A6a: 5.9 ± 1.2 km/h mean error per visit, pooled over all RSUs, against 22.8 ± 1.0 km/h from guessing. A6b: one RSU learns the timing of about 26% of queries, exactly as the leakage function predicts. Mitigations (report jitter, dummy reports, fixed-rate reporting) are future work.|
|Cross-RSU linking|Possible only if RSUs collude.|A6c, labelled as a collusion experiment: colluding neighbours link a vehicle's sessions with 98–100% accuracy, against 72–95% at random, the gap growing with traffic. Non-collusion is therefore a load-bearing assumption.|
|Cloud leakage attacks|L1, L2 and the region pattern allow order recovery, value estimation and per-vehicle inference.|A1: order recovery reaches Kendall τ-b 0.31 ± 0.02 on the realistic workload with padding (0.51 without), and up to about 0.9 with uniform queries and no padding. A2: value estimates beat the prior median by at most about 5 km/h, and do worse than it in several settings. A3: per-vehicle speeding inference beats a fitted public-information baseline only in sparse areas at (1, 1), where indexes hold one vehicle (AUC 0.77 against 0.67), and gains nothing at (16, 3) or in busy areas. An attacker that knows which indexes are V's reaches AUC 0.93 at sparse (1, 1); k_min ≥ 3 removes that situation. Our attacker is a lower bound, not a proof of privacy. Higher n_min and k_min delay outsourcing in sparse areas (staged records stay searchable at the PCS meanwhile).|
|Availability|An RSU can drop everything. S4 detects this; it does not prevent it.|Alarms name the RSUs involved.|
|Freshness of the present window|An RSU can withhold envelopes from fetch_unsent; that query misses them without notice, and they are ingested later or caught by S4 (#50).|Stated as a limitation.|
|Tail loss|Records dropped after a vehicle's last transmission open no gap until it transmits again (#64).|Counted separately in tests.|
|False data from vehicles|Signatures give accountability, not truth.|Out of scope.|
|Flooding|No rate limiting (#51). A flooding vehicle can stall a quiet region's batching.|STAGING_OVERFLOW alarm.|
|Collusion, radio identifiers, a compromised PCS|Outside the model.|Future work.|

## 7. Formal model

**Tool:** ProVerif, in the Dolev–Yao model with unbounded sessions. The attacker controls the whole network between vehicles and the PCS, which is stronger than any set of RSUs. It is also given the signing keys of compromised vehicles and the bearer token of one compromised RSU.

**Abstractions:** HPKE as ideal public-key encryption, Ed25519 as an ideal signature, the ack as ideal authenticated encryption with associated data, SHA-256 as a free hash function.

**Queries:**

- **Q1 (secrecy):** the attacker never learns the speed, data or k_ack of an honest vehicle's envelope.
- **Q2 (record authenticity, S2):** PCSIngest(vid, seq, rsu, content) implies VehicleSend(vid, seq, rsu, content) for every honest vid.
- **Q3 (ack authenticity, S3):** VehicleAcceptAck(vid, seq, status, handle, k_ack) implies PCSAck with the same arguments, injectively.
- **Q4 (origin binding, S6):** PCSIngest with forwarder r implies VehicleSend addressed to r, even when the compromised RSU forwards honest RSUs' envelopes.
- **Q5 (optional, equivalence):** a real ack and a dummy ack are indistinguishable to the attacker, and so are a RECORD and a DELETE envelope. ProVerif may not terminate on these; if it does not, S1 rests on the proof sketch.

**Left to tests:** the chain, gap and alarm logic, exactly-once ingest, flush idempotency and the batching invariant all need counters and mutable state that ProVerif handles poorly. They are covered by P2 §13.2 tests 4 to 7 and 12 and by the property tests. Timing is covered by the attack evaluation.

**Results (ProVerif 2.05, SEC-M1):**

|   |   |
|---|---|
|Query|Result|
|Q1 secrecy of speed and k_ack|Proved|
|Q2 record authenticity|Proved|
|Q3 ack authenticity (injective)|Proved|
|Q4 origin binding, including through the compromised RSU|Proved|
|Q5 RECORD vs DELETE envelope|Proved (diff-equivalence)|
|Q5 real vs dummy ack|Cannot be proved: ProVerif reports only derivations with no matching trace, a known limit of diff-equivalence. S1 rests on the proof sketch (step H2) for this part.|

The whole model is checked in under a second. **Sanity checks:** ingest, ack acceptance and the origin-check failure are all reachable, so the model is not vacuous. With the origin check removed, Q4 fails with the expected attack: the compromised RSU captures an envelope addressed to the honest RSU and flushes it as its own, and the PCS records the wrong RSU. The check is therefore exactly what enforces S6.

## 8. Coverage

|   |   |   |   |
|---|---|---|---|
|Property|Argument|ProVerif|Tests and experiments|
|S1|Hybrid, IND-CCA2 + IND-CPA|Q1, Q5|Test 3 (dummy acks), test 11 (RSU trace fields)|
|S2|EUF-CMA|Q2|Test 1 (tampering, bad signature, revoked vid)|
|S3|INT-CTXT|Q3|Test 3 (wrong key or digest fails)|
|S4|Protocol|–|Tests 4 and 12 (faulty RSUs)|
|S5|Protocol|–|Tests 4, 5 and 6|
|S6|EUF-CMA + tokens|Q4|Test 12 (forwarding another RSU's envelopes)|
|S7|Composition with Demertzis et al.|–|Leakage tests against P1 §10; A1–A3|
|S8|Invariant|–|Test 7 (property test)|

## 9. Change log

v0.1: first version.

v0.1.1: ProVerif results added to Section 7.