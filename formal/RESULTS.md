# ProVerif results: edge ingest protocol (SEC-M1)

Model of the vehicle → RSU → PCS ingest path (P2 §§4–7) for `docs/SECURITY.md` §7.
Reproduce with `formal/run.sh` (raw output in `formal/out/`).

## Setup

- **ProVerif 2.05** (Blanchet, Cheval, Sylvestre). The source came from opam (`opam source proverif.2.05`) and was built with `./build -nointeract` on OCaml 4.14.2 in an opam switch. The opam package itself could not be installed: it depends on `lablgtk`, which needs the system package `gtk2-devel`, and installing that needs sudo. The `-nointeract` build leaves out only the GTK interactive simulator.
- **Machine:** Intel Core i5-11320H (8 threads), 15 GB RAM, Fedora 42, Linux 6.19.14.
- **Time:** wall time for the whole file. ProVerif proves all queries of a file in one run, so there is no per-query time.

## Results

| Query | Meaning | File | Result | Time |
| --- | --- | --- | --- | --- |
| Q1a | `query secret speed`: an honest session's payload stays secret | ingest.pv | **true** | 0.05 s |
| Q1b | `query secret kack`: an honest session's ack key stays secret | ingest.pv | **true** | (same run) |
| Q2 | `PCSIngest(v,s,f,m,k) ==> VehicleSend(v,s,f,m,k) ∨ Compromised(v)` | ingest.pv | **true** | (same run) |
| Q3 | `inj-event VehicleAcceptAck(v,s,st,hd,k) ==> inj-event PCSAck(v,s,st,hd,k)` | ingest.pv | **true** | (same run) |
| Q4 | `PCSIngest(v,s,f,m,k) ==> VehicleSend(v,s,f,m',k') ∨ Compromised(v)` | ingest.pv | **true** | (same run) |
| Q4b | Q4 with f = rsu_bad | ingest.pv | **true** | (same run) |
| Q5a | Real ack vs dummy ack (diff-equivalence) | equiv_ack.pv | **cannot be proved** (see below) | 0.19 s |
| Q5b | RECORD vs DELETE envelope (diff-equivalence) | equiv_type.pv | **true** | 0.04 s |

**Query forms:**
- **Q1:** uses `query secret x` on the names that `new` binds in `VehicleSession`. This is reachability secrecy over all sessions. The PCS's pattern variables are named `speed_rx` and `kack_rx`, so the query covers only the vehicle's fresh names. In the first run the PCS used the names `speed` and `kack`, the query matched them, and Q1 came out false. The trace showed the attacker "learning" a term it had made itself, so that was a naming mistake in the model, not a flaw in the protocol.
- **Q2:** `PCSIngest` carries `kack`, so the whole signed body (vid, seq, rsu, speed, kack) must match.
- **Q4:** Q2 with the content left open: only vid, seq and the forwarder f must match.
- **Q4b:** Q4 with f fixed to rsu_bad, the case the prompt names. It is there so that the broken variant shows that exact attack.

### Q5a: why it is inconclusive

ProVerif checks diff-equivalence, which is stronger than observational equivalence. It reports two derivations:

1. The honest vehicle decrypts the ack. On the real side `sdec` succeeds and on the dummy side it fails. Diff-equivalence counts a test that goes differently on the two sides as distinguishing, even though the vehicle sends nothing afterwards in either case. ProVerif reconstructs this "trace", but no attacker sees any difference.
2. The attacker compares the real ack with a dummy ack from another processing of the same envelope. ProVerif reports "Could not find a trace corresponding to this derivation". This is a false attack caused by how ProVerif abstracts fresh names.

A scratch copy (not committed) where the vehicle does not process the ack got rid of derivation 1. ProVerif still reported "cannot be proved" because of derivation 2, again with no trace.

This is not an attack, and per the rules the model was not changed to force a proof. The real-vs-dummy part of S1 rests on the proof sketch in SECURITY.md §5 (step H2, IND-CPA of AES-GCM). Q1b supports it: `kack` stays secret.

## Sanity checks

**Reachability** (ingest.pv). Each of these queries asks ProVerif to prove that the event never happens, so "false" means it was reached, with a trace:

| Query | Result |
| --- | --- |
| R1: an honest vehicle's envelope addressed to rsu_good is ingested via rsu_good (`VehicleSend ∧ PCSIngest`) | false, so reachable |
| R2: the same via rsu_bad | false, so reachable |
| R3: an honest vehicle accepts an ack | false, so reachable |
| R4: the origin check fires (`OriginMismatch`) | false, so reachable |

**Broken variant** (`ingest_broken_origin.pv`, with the PCS's `rsu <> fwd` check removed):

| Query | Result |
| --- | --- |
| Q4 | **false** |
| Q4b | **false** |
| Q2 | **false** (it carries the forwarder) |
| Q1, Q3 | still true |
| R4 | true (unreachable, since the check is gone) |

The Q4b attack trace: an honest vehicle addresses an envelope to rsu_good and broadcasts it. The attacker holds rsu_bad's bearer token, captures the envelope, and submits it to the PCS as part of an rsu_bad flush. With no origin check, the PCS opens it, verifies the vehicle's valid signature and records it with forwarder rsu_bad, although the vehicle never addressed it there.

Unrestricted Q4 also fails, with the mirror attack: the attacker redirects an envelope addressed to rsu_bad through the honest RSU, and the PCS records it under rsu_good.

On the main model all of these queries hold, so the origin check is exactly what enforces S6.

## What is not modelled

The PCS keeps no state between envelopes. Section 7 of `docs/SECURITY.md` leaves these to tests (P2 §13.2) and the attack evaluation:

| Not modelled | Covered by |
| --- | --- |
| seq counters (seq is a fresh name per envelope), and the prev_hash chain, CHAIN_BREAK, gaps and GAP_TIMEOUT / GAP_TOO_LARGE alarms | P2 §13.2 test 4 (chain), test 12 (faulty RSUs) |
| The (vid, seq) table: replays, duplicates (DUPLICATE acks), EQUIVOCATION, resends through other RSUs | Tests 4, 5 and 6 |
| Flush handling: bearer tokens as such, flush_id idempotency, commit before ack | Test 5 (retried flushes, crash mid-flush) |
| Batching, n_min / k_min, regions, consolidation | Test 7 (property test), test 8 |
| Timing: arrival times and dwell-time side channels | Attack evaluation (A6a, A6c) |
| Revocation, content checks (format, ts window), DELETE semantics, statuses other than ACCEPTED / ackstatus(type) | Test 1 (tampering, bad signature, revoked vid), test 13 (delete authorization) |
| Fixed sizes and encodings, HPKE internals, the domain-separation prefixes | Tests 1 and 2 (offsets, RFC 9180 vectors), test 3 (ack sizes) |

Every `.pv` file lists its abstractions in its header comment: ideal HPKE, signature and AEAD, and a free hash.
