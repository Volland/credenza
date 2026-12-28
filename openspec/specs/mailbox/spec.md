# mailbox Specification

## Purpose

The per-owner mailbox: one ordered operation log over the receipts ingest writes, with pull, ack, lease and expiry semantics defined by the Lean model `Credenza.Mailbox` and refined by the store-backed implementation and the relay host.

## Requirements

### Requirement: The mailbox sequence is the transaction number
Each owner file SHALL have one mailbox sequence: the sequence number of an entry SHALL be the tiramemsu transaction number of the transaction that wrote it, so sequence numbers SHALL strictly increase in write order and MAY have gaps. Each entry SHALL be written in its own transaction; an arrival with `tx ≤ last` SHALL fail with `sequence-regression`. Milestone: M2.

#### Scenario: Gaps are allowed
- **WHEN** entries are written in transactions 41 and 44, with transactions 42 and 43 used for grant and policy writes
- **THEN** the entries have sequence numbers 41 and 44 and no entry has 42 or 43

#### Scenario: Regression is rejected
- **WHEN** the model is asked to append an arrival with `tx = 40` after the last sequence 44
- **THEN** the box is unchanged and the reply is `error "sequence-regression"`

#### Scenario: Machine-checked sequence
- **WHEN** the proofs library builds
- **THEN** `seq_is_tx` and `wf_preserved` hold: an appended entry's sequence equals its transaction number and `Wf` (strictly increasing sequences, unique hashes, node times non-decreasing with sequence) is preserved by every operation

#### Scenario: Differential sequence
- **WHEN** the oracle runs kind `mailbox-trace` cases (generated and corpus) with transaction numbers that skip
- **THEN** Rust and the Lean model agree on every reply and the final box, compared in JCS

### Requirement: Every accepted arrival has exactly one entry
An arrival whose routed outcome is `projected` or `receiptOnly` SHALL produce exactly one entry with its message hash, and no operation SHALL remove an entry or change its sequence, hash, sender or kind; acks, retention and erasure change only the entry's `acked` and `blob` fields (receipts outlive payloads). Milestone: M2.

#### Scenario: Receipt-only message on the relay
- **WHEN** the relay routes an owner-custody message to `receiptOnly` in transaction 70
- **THEN** the relay's box has one entry with sequence 70 for that hash

#### Scenario: Payload erased, entry stays
- **WHEN** an `until-ack` entry is acked and its blob is deleted
- **THEN** the entry is still returned by a pull from an earlier cursor, with `blob = false`

#### Scenario: Machine-checked no loss
- **WHEN** the proofs library builds
- **THEN** `arrive_exactly_once` and `entries_never_removed` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential no loss
- **WHEN** the oracle runs `mailbox-trace` cases mixing arrivals, acks, ticks and pulls
- **THEN** Rust and the Lean model agree on the final entry list, and each accepted arrival's hash appears exactly once

### Requirement: Duplicate arrivals are idempotent
An arrival whose message hash already has an entry SHALL leave the box unchanged and reply `existing <seq>` with the original sequence number, before any routing or policy is re-evaluated, matching tiramemsu's idempotent assert (`Existing`). Milestone: M2.

#### Scenario: Sender retries
- **WHEN** a message with hash `h` was entered at sequence 52 and the same message arrives again
- **THEN** the reply is `existing 52`, no transaction is written, and no new receipt appears

#### Scenario: Retry after the payload was erased
- **WHEN** the entry for `h` was acked and its blob deleted, and `h` arrives again
- **THEN** the reply is `existing 52` and the blob is not re-created

#### Scenario: Machine-checked idempotent arrival
- **WHEN** the proofs library builds
- **THEN** `duplicate_existing` holds: `e ∈ b.entries → e.hash = a.hash → apply s b (.arrive tx t a) = (b, .existing e.seq)`

#### Scenario: Differential duplicates
- **WHEN** the oracle runs `mailbox-trace` cases in which generated arrivals are replayed
- **THEN** Rust and the Lean model agree on every reply

### Requirement: Order is FIFO per sender only
For two entries from the same sender, the one with the earlier node time SHALL have the smaller sequence number; the mailbox SHALL make no ordering promise between different senders beyond sequence order. Milestone: M2.

#### Scenario: One sender, two messages
- **WHEN** Bob's messages arrive at node times 10 and 12
- **THEN** the message from time 10 has the smaller sequence number

#### Scenario: Interleaved senders
- **WHEN** Bob's and Carol's messages arrive interleaved
- **THEN** each sender's messages are in arrival order and the interleaving follows transaction order

#### Scenario: Machine-checked per-sender order
- **WHEN** the proofs library builds
- **THEN** `fifo_per_sender` holds: `Wf b`, same sender and `e₁.at < e₂.at` imply `e₁.seq < e₂.seq`

#### Scenario: Differential order
- **WHEN** the oracle runs `mailbox-trace` cases with three senders and non-decreasing node times
- **THEN** Rust and the Lean model agree on the sequence of every entry

### Requirement: Pull returns visible entries after the cursor
`pull who grant cursor filter limit` at node time `t` SHALL return, in sequence order, the first `limit` entries after `cursor` that `mayPull` allows and `filter` matches. The owner sees every entry; a grantee only those where `visible s g (recordOf e) t`, clipped to the grant start unless `history: true`. A filter names at most one protocol and one sender and applies after `mayPull`, so it only narrows. A pull SHALL not change the box. Milestone: M2.

#### Scenario: Agent with a protocol grant
- **WHEN** an agent with a `read` grant on `https://example.org/chat` path `message` pulls from cursor 0 with limit 50
- **THEN** it receives only entries of that protocol and path, in sequence order, at most 50

#### Scenario: Entries before the grant start
- **WHEN** the grant's window starts at node time 1 000 without `history`, and entries exist at 900 and 1 100
- **THEN** the pull returns only the entry at 1 100

#### Scenario: Filtered pull
- **WHEN** the owner pulls from cursor 0 with a filter naming sender `did:web:bob.example`
- **THEN** it receives only Bob's entries, in sequence order

#### Scenario: Filter cannot widen a grant
- **WHEN** an agent whose grant covers only `https://example.org/chat` pulls with a filter naming another protocol
- **THEN** the result is empty

#### Scenario: Machine-checked pull
- **WHEN** the proofs library builds
- **THEN** `pull_spec` and `pull_no_mutation` hold: the result equals `(b.entries.filter (fun e => e.seq > c ∧ mayPull s b who g e t ∧ matches f e)).take n` and the box is unchanged

#### Scenario: Differential pull
- **WHEN** the oracle runs `mailbox-trace` cases with pulls by the owner and by agents holding generated grants, with empty and generated filters
- **THEN** Rust and the Lean model agree on the returned entries

### Requirement: Paging from the last sequence loses nothing
A consumer that pulls again from the sequence of the last entry it received SHALL eventually receive every entry it may pull, so delivery is at least once: an entry visible to the puller that matches the pull's filter, with a sequence between the cursor and the last returned sequence, SHALL be in the returned page. Milestone: M2.

#### Scenario: Consumer crashes before acking
- **WHEN** an agent pulls entries 60–65, crashes, and restarts from its persisted cursor 59
- **THEN** it receives entries 60–65 again

#### Scenario: No gap between pages
- **WHEN** a page of limit 2 returns sequences 60 and 63, and 61 and 62 are not visible to the agent
- **THEN** the next pull from cursor 63 misses no entry the agent may see

#### Scenario: Filtered paging
- **WHEN** a consumer pages with limit 2 and a filter naming one protocol, each time from the last sequence it received
- **THEN** the union of its pages is every entry of that protocol it may see, each once

#### Scenario: Machine-checked no gap
- **WHEN** the proofs library builds
- **THEN** `pull_no_gap` holds: every entry the puller may see that matches `f`, with `c < e.seq ≤ (es.getLast h).seq`, is in `es`

#### Scenario: Differential paging
- **WHEN** the oracle runs `mailbox-trace` cases that page through the box with small limits and generated filters
- **THEN** Rust and the Lean model agree on every page, and the union of pages equals one unlimited pull with the same filter

### Requirement: Ack keeps the receipt and applies retention
`ack` of one entry SHALL require the acker to be the owner or a grantee who may pull it and whose grant lists `process`; it SHALL set `acked`, and for `until-ack` retention (and for owner-custody entries on the relay) delete the blob. It SHALL never remove the entry; acking twice SHALL be a no-op. An ack the acker may not make fails with `ack-not-permitted`. Milestone: M2.

#### Scenario: Agent acks an until-ack message
- **WHEN** an agent with `read` and `process` on the entry's path acks entry 61 with retention `until-ack`
- **THEN** entry 61 is `acked`, its blob is deleted after the graph commit, and its receipt remains

#### Scenario: Read-only agent cannot ack
- **WHEN** an agent whose grant lists only `read` acks entry 61
- **THEN** the reply is `error "ack-not-permitted"` and nothing changes

#### Scenario: Forever retention keeps the blob
- **WHEN** the owner acks an entry whose protocol declares `retention: forever`
- **THEN** the entry is `acked` and the blob is kept

#### Scenario: Machine-checked ack
- **WHEN** the proofs library builds
- **THEN** `ack_until_ack_releases_blob`, `ack_requires_permission` and `ack_idempotent` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential ack
- **WHEN** the oracle runs `mailbox-trace` cases acking with each retention kind and each permission combination
- **THEN** Rust and the Lean model agree on every reply and on each entry's `acked` and `blob`

### Requirement: Ack up to a cursor covers only what the acker may ack
`ack upTo n` SHALL ack exactly the entries with sequence at most `n` that the acker may ack, and SHALL leave every other entry, including entries leased live by another holder, unchanged; the reply SHALL give the number acked. Milestone: M2.

#### Scenario: Agent acks up to its cursor
- **WHEN** an agent acks up to 65 and entries 60–65 include two from a protocol outside its grant
- **THEN** only the four entries it may ack are acked and the reply is `acked 4`

#### Scenario: Machine-checked bounded ack
- **WHEN** the proofs library builds
- **THEN** `ack_upto_exact` holds: an entry's `acked` changes under `ack upTo n` iff `e.seq ≤ n`, the acker may ack it, it is not leased live by another holder, and it was not acked

#### Scenario: Differential bounded ack
- **WHEN** the oracle runs `mailbox-trace` cases of `upTo` acks by agents with overlapping grants
- **THEN** Rust and the Lean model agree on the reply and every entry's `acked`

### Requirement: Leases are exclusive and expire at node time
`claim h d` SHALL give the claimer a lease on entry `h` expiring at node time `t + min d maxLease`, only if it may ack `h` and no other holder's lease on `h` is live (`expires > t`), else fail with `lease-held`; the holder may renew or release. Leases SHALL live in the tiramemsu volatile table and never change entries or history. Milestone: M2.

#### Scenario: Competing consumers
- **WHEN** agents A and B, both permitted, claim entry 61 at node time 1 000 with duration 30 000, A first
- **THEN** A holds the lease until 31 000 and B gets `error "lease-held"`

#### Scenario: Lease expires
- **WHEN** A neither acks nor renews and B claims entry 61 at node time 31 000
- **THEN** B holds the lease

#### Scenario: Ack under another's lease
- **WHEN** B acks entry 61 while A's lease is live
- **THEN** the reply is `error "lease-held"`; the owner's ack is still allowed

#### Scenario: Machine-checked leases
- **WHEN** the proofs library builds
- **THEN** `claim_exclusive`, `claim_after_expiry`, `lease_bounded` and `lease_no_history` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential leases
- **WHEN** the oracle runs `mailbox-trace` cases with two to four consumers claiming, renewing, releasing and acking at generated node times
- **THEN** Rust and the Lean model agree on every reply and the lease table

### Requirement: Leases end when their grant is revoked
A lease claimed under a grant SHALL stop being live at the node time that grant, or any link of its chain, is revoked: from then on it SHALL not block another permitted consumer's claim or ack, and the revoked grantee SHALL not claim, renew or ack. Owner leases are unaffected. Milestone: M2.

#### Scenario: Agent revoked while holding a lease
- **WHEN** agent A holds a lease on entry 61 until node time 31 000, A's grant is revoked at 5 000, and agent B, also permitted, claims entry 61 at 5 000
- **THEN** B holds the lease, and a renewal by A at 5 001 fails

#### Scenario: Machine-checked revocation releases leases
- **WHEN** the proofs library builds
- **THEN** `revoked_lease_not_live` and `claim_after_revocation` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential leases under revocation
- **WHEN** the oracle runs `mailbox-trace` cases interleaving claims and renewals with revocations of the holders' grants at generated node times
- **THEN** Rust and the Lean model agree on every reply and the lease table

### Requirement: Requests time out at their deadline
For an entry that is a request of a declared request/response pair with reply deadline `d`, a tick at node time `t ≥ d` SHALL, if no reply entry exists, write exactly one `timedOut` entry referencing the request, in its own transaction; a request SHALL never get two `timedOut` entries. Milestone: M2.

#### Scenario: No reply in time
- **WHEN** a request entered at node time 0 declares a 60 000 ms reply TTL and no reply arrives by 60 000
- **THEN** the tick at node time 60 000 writes one `timedOut` entry for that request

#### Scenario: Reply in time
- **WHEN** the reply arrives at node time 59 999
- **THEN** no `timedOut` entry is written for that request

#### Scenario: Machine-checked timeouts
- **WHEN** the proofs library builds
- **THEN** `tick_times_out` and `timeout_once` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential timeouts
- **WHEN** the oracle runs `mailbox-trace` cases with requests, replies and ticks around each deadline
- **THEN** Rust and the Lean model agree on every reply and the final box

### Requirement: Late and unmatched replies are refused
An arrival that replies to a request whose deadline `d ≤ t` (node time) SHALL be refused `(admission, "reply-after-timeout")`, and a reply to an unknown request SHALL be refused `(admission, "reply-unknown-request")`; both SHALL get a refusal receipt and no entry. Milestone: M2.

#### Scenario: Reply after the deadline
- **WHEN** the reply to a request with deadline 60 000 arrives at node time 60 001
- **THEN** it is refused with stage `admission` and rule `reply-after-timeout`, whether or not the tick has run

#### Scenario: Reply to nothing
- **WHEN** a message declares itself a reply to a hash with no entry
- **THEN** it is refused with rule `reply-unknown-request`

#### Scenario: Machine-checked late replies
- **WHEN** the proofs library builds
- **THEN** `late_reply_refused` and `reply_unknown_refused` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential late replies
- **WHEN** the oracle runs `mailbox-trace` cases of replies at generated node times relative to deadlines
- **THEN** Rust and the Lean model agree on every reply

### Requirement: Refused arrivals get a receipt but no entry
An arrival whose routed outcome is `refused stage rule` SHALL write a refusal receipt with its hash, stage, rule and node time, outside the mailbox sequence, and SHALL add no entry; the owner can list refusal receipts, but no pull returns them. Milestone: M2.

#### Scenario: Stranger refused
- **WHEN** a message from a sender without a relationship is refused `(envelope, "relationship-required")`
- **THEN** a refusal receipt is written, and a pull from cursor 0 by the owner does not include it

#### Scenario: Machine-checked refusals
- **WHEN** the proofs library builds
- **THEN** `refused_no_entry` holds: a refused arrival leaves `entries` unchanged and adds one refusal receipt

#### Scenario: Differential refusals
- **WHEN** the oracle runs `mailbox-trace` cases whose arrivals carry generated `route` outcomes
- **THEN** Rust and the Lean model agree on entries and refusal receipts

### Requirement: Subscriptions end when their grant is revoked
A subscription SHALL deliver an entry only if `mayPull` holds at that entry's node time, and SHALL close with `grant-revoked` when its grant (or any link of its chain) is revoked; a pull by a grantee whose grant is revoked at or before the pull's node time SHALL return no entries. Milestone: M2.

#### Scenario: Revocation during a subscription
- **WHEN** an agent's grant is revoked at node time 2 000 and entries arrive at 1 999 and 2 001
- **THEN** the subscription delivers the entry at 1 999, then closes with `grant-revoked`, and never delivers the entry at 2 001

#### Scenario: Pull after revocation
- **WHEN** the agent pulls from cursor 0 at node time 2 500
- **THEN** the result is empty

#### Scenario: Machine-checked revocation
- **WHEN** the proofs library builds
- **THEN** `revoked_pull_empty` and `subscription_sound` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential revocation
- **WHEN** the oracle runs `mailbox-trace` cases interleaving revocations with arrivals and pulls
- **THEN** Rust and the Lean model agree on every returned entry

### Requirement: Owner-custody entries stay opaque on the relay
On the relay, an entry for a message whose type rule has `custody: owner` SHALL be opaque (sealed payload, envelope receipt only), SHALL be pullable only by the owner VID, and SHALL have its blob deleted when the owner acks it after its core has ingested it. Milestone: M2.

#### Scenario: Agent pulls on the relay
- **WHEN** an agent with a `read` grant on an owner-custody protocol pulls from the relay
- **THEN** no owner-custody entry is returned

#### Scenario: Owner fetches and acks
- **WHEN** an owner device pulls opaque entry 80 from the relay, its core ingests it, and the owner acks 80 at the relay
- **THEN** the relay deletes the blob of entry 80 and keeps its receipt

#### Scenario: Machine-checked opacity
- **WHEN** the proofs library builds
- **THEN** `relay_owner_custody_opaque` and `opaque_only_owner` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential opacity
- **WHEN** the oracle runs `mailbox-trace` cases with `host = relay` and mixed custody
- **THEN** Rust and the Lean model agree on every pull and ack reply

### Requirement: Unfetched owner-custody payloads expire on the relay
On the relay, the blob of an owner-custody entry that the owner has not acked SHALL be deleted by the first tick at a node time `t ≥ addedAt + unfetchedTtl`, where `unfetchedTtl` is a relay setting (default 30 days, from 1 to 365 days). The entry and its receipt SHALL remain, with `blob = false`, and no envelope field SHALL set or hint at the lifetime. Before that time a tick SHALL keep the blob. Milestone: M2.

#### Scenario: Owner never fetches
- **WHEN** opaque entry 80 entered at node time 0 is never acked, with the default `unfetchedTtl`
- **THEN** the tick at 30 days deletes its blob, and a pull by the owner still returns entry 80 with `blob = false`

#### Scenario: Fetched in time
- **WHEN** the owner acks entry 80 on day 29
- **THEN** its blob is deleted by the ack, and the tick at 30 days changes nothing

#### Scenario: Machine-checked unfetched expiry
- **WHEN** the proofs library builds
- **THEN** `unfetched_blob_expires` and `unfetched_blob_kept` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential unfetched expiry
- **WHEN** the oracle runs `mailbox-trace` cases with `host = relay`, mixed custody and ticks around each entry's `addedAt + unfetchedTtl`
- **THEN** Rust and the Lean model agree on every reply and each entry's `blob`
