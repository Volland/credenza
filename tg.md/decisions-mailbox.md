---
type: Decision
status: accepted
date: 2026-12-27
openspec: [mailbox]
---
# M2 mailbox decisions

Decisions of the `m2-mailbox` change: its design decisions D1–D12 first, then those made while building it, from the store binding to the relay host.

## The mailbox is a verified operation log over receipts

D1: entries are receipt statements in the owner file, the sequence is the tiramemsu transaction number, and leases live in the volatile table; `Credenza.Mailbox.apply` defines every operation and Rust refines it.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="seq-is-tx" outcome="chosen">

Sequence = transaction number, one entry per transaction. It increases for free under the single writer, and gaps are harmless to cursors.

</option>

<option id="dense-counter" outcome="rejected">

A separate dense counter: a second source of truth to keep in step with transactions across crashes.

</option>

## An arrival is the ingest transaction

D2: an arrival is the transaction ingest already commits for an admitted or receipt-only message; the mailbox's own writes are the `acked` statement, the timeout entry and the refusal receipt.

- motivated_by:: [[decisions#Single enforcement path]] {note: "ingest stays the only write path for messages (adr:0024)"}
- motivated_by:: [[decisions#Receipts and blobs]]

As built, the sequence is read as the transaction that wrote the item's `kind` statement (`cz_ingest::mailbox::item_seq`), not from `receivedAt`, which holds a node time.

<option id="receipts-are-entries" outcome="chosen">

No duplicated state, and "exactly one entry per arrival" follows from ingest's idempotent assert.

</option>

<option id="entry-table" outcome="rejected">

A separate entry record written after ingest. It needs a second transaction per message, which breaks seq = tx, and a crash between the two would lose mail.

</option>

## Ack and claim need process, pull needs read

D3: a grantee pulls what `visible` allows; acking deletes `until-ack` payloads for everyone and claiming withholds an entry, so both also need `process` in the grant's leaf scope.

- motivated_by:: [[decisions#Grants as VCs]]

<option id="process-for-ack" outcome="chosen">

Reuses `Action.process`, so the M0 model is unchanged.

</option>

<option id="new-ack-action" outcome="rejected">

A new `Action.ack` changes the M0 vocabulary, the grant schema and every oracle case for one bit of meaning.

</option>

<option id="read-implies-ack" outcome="rejected">

Anyone who may read may ack, so a read-only auditor could erase the owner's mail.

</option>

## Pull returns every visible entry and claims arbitrate

D4: pull does not hide entries leased by others; competing consumers pull, then claim, and the loser gets `lease-held`. Pull stays a pure function of the box.

- motivated_by:: [[decisions#Mailbox delivery]]

<option id="pull-hides-leased" outcome="rejected">

Hiding leased entries makes pull depend on the volatile table and node time, and an expiring lease would make entries flicker in and out of pages.

</option>

## Pull takes a filter applied after mayPull

D5: the filter names at most one protocol and at most one sender and runs after `mayPull`, so it only narrows; `pull_no_gap` covers filtered pulls. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary, note: "adr:0012 pull(after, filter, limit)"}

<option id="grant-is-the-filter" outcome="rejected">

The grant's scope as the only filter. A broad agent would page through everything to find one sender's mail.

</option>

## Timeouts are entries and refusals are not

D6: a timeout entry gets a sequence number because consumers must see it; refusal receipts stay outside the sequence. A reply at or after its deadline is refused whether or not the tick ran.

- motivated_by:: [[decisions#Restrict-only policy]] {note: "every refusal is recorded"}
- motivated_by:: [[decisions#Mailbox delivery]]

As built, the timeout entry is ingest's `urn:cz:p:timedOut` statement itself, written by `cz_ingest::record_timeouts` one transaction per request so that each has its own sequence. The requester is not notified over TSP (settled 2026-12-27).

## Entry leases name their grant in the holder

D7: an entry lease is the tiramemsu lease on `(urn:cz:mailbox:leases, entry subject)`, held by the owner VID or `urn:cz:grant:<id>`, so the model's `Lease.grant` survives in a lease that carries no value.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "leases are volatile and leave no history"}
- motivated_by:: [[constraints#Tiramemsu leases carry no value]] {weight: primary}

Because tiramemsu judges liveness by expiry alone, a claim the model grants over another holder's revoked lease releases that lease and claims in one transaction (`OwnerStore::claim_lease_replacing`). Durations are capped at `maxLease` (default 300 000 ms).

<option id="grant-in-holder" outcome="chosen">

No tiramemsu change: the grant is recoverable from the holder, and revocation is checked where the model checks it.

</option>

<option id="side-table" outcome="rejected">

A statement mapping lease to grant. It writes history for volatile state and must be kept in step with the lease.

</option>

<option id="tiramemsu-lease-value" outcome="rejected">

A value field on tiramemsu leases: a new upstream prerequisite for one id.

</option>

## Leases end when their grant is revoked

D8: a grantee's lease stops being live when its grant, or any link of its chain, is revoked; ingesting a revocation also releases the leases held under the revoked subtree, in its transaction. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Grants as VCs]] {weight: primary, note: "revocation is local and immediate"}

The release at ingest is hygiene only: correctness rests on the claim-time check. A transaction cannot list leases, so ingest reads them just before the revocation's commit; the owner file's single writer makes that safe.

<option id="expire-only" outcome="rejected">

Leases end only at expiry, and agent-access is relaxed.

</option>

## Subscriptions use read and the relay subscription leases

D9: `subscribe` delivers what `pull` would, gated by `mayPull`; on the relay a live subscription holds its subscription lease so the owner file stays open, and the stream ends with `grant-revoked`.

- motivated_by:: [[decisions-relay#Subscriptions hold leases in the owner file]]
- motivated_by:: [[decisions#Grants as VCs]]

## The first permitted ack counts

D10: the first ack covering an entry, one entry or `upTo` a sequence, by the owner or a grantee who may ack it, sets `acked` and starts the blob deletion; later acks are no-ops. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Receipts and blobs]]

## Unfetched owner-custody payloads expire

D11: on the relay, the tick deletes the blob of an unacked opaque entry once `addedAt + unfetchedTtl ≤ t` and keeps the entry and receipt; `unfetchedTtl` is a relay setting, 30 days by default, 1 to 365.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]

<option id="envelope-hint" outcome="rejected">

A retention hint on the outer envelope leaks the protocol's retention to the relay and lets a sender pin relay storage.

</option>

<option id="ack-only" outcome="rejected">

Waiting for the owner's ack forever: an owner who never returns fills the relay.

</option>

## Mailbox Lean first

D12: the tasks put the model, the 30 theorems and the oracle kind before any `cz-mailbox` code; `lake exe policy-check --change m2-mailbox --strict` is the final gate.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

## Store-backed mailbox decides with the model

Built for task 5.1: `cz_mailbox::Mailbox` reads the model's box back from the owner file, decides with `model::apply` and then writes what the decision implies, so store operations refine the proven model by construction.

- motivated_by:: [[decisions-mailbox#The mailbox is a verified operation log over receipts]] {weight: primary, since: "m2-mailbox 5.1"}

<option id="decide-then-write" outcome="chosen">

One decision function for the differential test and the store. The cost is a full read of the box on every operation, which is fine at M2 sizes.

</option>

<option id="hand-written-store-ops" outcome="rejected">

Store operations written again against the graph: a second implementation that the differential test would not cover.

</option>

## Store binding behind a default feature

Built for task 5.1: the store binding links the store and protocol crates, which need a browser randomness host on wasm32, so it sits behind the default `store` feature and the pure model builds for bare wasm32.

- motivated_by:: [[decisions#Rust engineering baseline]] {weight: primary, since: "m2-mailbox 5.1"}

## Relay receipts are deduplicated by payload

Built for task 5.3: a relay's receipt-only and held receipts were keyed by node time, so a retransmission made a second entry; ingest now returns the receipt already kept for the same sender and payload CID.

- motivated_by:: [[decisions-mailbox#An arrival is the ingest transaction]] {weight: primary, since: "m2-mailbox 5.3"}

## Relay mailbox settings and ticks

Built for task 5.10: `unfetchedTtl` lives in the relay's system file; open files are ticked by `Relay::tick_open` and a file is ticked as it opens, so a file that stayed closed gets the same result at its next open.

- motivated_by:: [[decisions-mailbox#Unfetched owner-custody payloads expire]] {weight: primary, since: "m2-mailbox 5.10"}
- motivated_by:: [[decisions-relay#Open on demand with an LRU of handles]]

A subscription is a sequence of `Relay::mailbox_subscribe` steps: each opens or renews the subscriber's lease and returns that step's delivery, and the step that ends with `grant-revoked` releases it. Over TSP, each `subscribe` operation is one step (see [[decisions-mailbox#Mailbox operations travel as typed TSP payloads]]).

## Mailbox operations travel as typed TSP payloads

Built for task 5.11: an operation is its own strict payload type, `credenza/mailbox/v1`, sent by the TSP sender the envelope authenticated. It is answered with a reply sealed back to that sender, and never stored.

- motivated_by:: [[decisions-tsp#Payload is JCS JSON with a type tag]] {weight: primary, since: "m2-mailbox 5.11"}
- motivated_by:: [[decisions-mailbox#An arrival is the ingest transaction]]

<option id="typed-op-payload" outcome="chosen">

A second payload type, versioned through `type` as the payload decision intends. An operation is not a record, so reading or acking the mailbox adds nothing to it. The envelope already authenticates the sender, so the operation needs no author signature.

</option>

<option id="ops-as-records" outcome="rejected">

Operations as signed messages to a built-in protocol, like `credenza:grants`. That fits the existing payload rule, but every pull or ack would be ingested, so readers would add entries to the log they read.

</option>

On the owner's core, `Store.receive` answers an operation with outcome `mailbox` and returns the reply, sealed to the sender, in `reply`. On the relay, `Relay::mailbox_payload` returns the reply payload for the host to seal, as `onboard_payload` does, and a `subscribe` opens or renews the sender's lease for 5 minutes. Each `subscribe` is one step: the subscriber renews it by subscribing again with the last sequence it received, and the relay does not push entries on its own.
