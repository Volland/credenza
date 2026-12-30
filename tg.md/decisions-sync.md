---
type: Decision
status: accepted
date: 2026-12-30
openspec: [owner-sync]
---
# M3 sync decisions

Decisions of the `m3-sync` change, settled on 2026-12-30 with the recommended defaults before the thirteen `owner-sync` requirements moved from `product-spec`, and open to amendment while the change is open.

## Merged statements are re-checked by the receiver

D2: every statement of an imported change set passes the receiver's protocol, shape, predicate, grant and policy checks before the merge commits, and one failure refuses the whole change set with `sync/ingest-check`.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="recheck" outcome="chosen">

Re-check on merge (adr:0024): a merged change set is the one write path that bypasses ingest.

</option>

<option id="trust-peer" outcome="rejected">

Trust the signed peer: one stolen key would bypass every protocol rule.

</option>

## The erasure log is exported as system statements

D3: the owner's signed erasure requests travel in the change set to the relay and come back on restore, as a new requirement and not an extension of "Erasure propagates through sync".

- motivated_by:: [[decisions#Partial replication]] {weight: primary}

<option id="new-requirement" outcome="chosen">

A separate requirement: it moves requests, and covers owner-custody records too.

</option>

## Cursors are per peer, so a new node VID starts from 0

D4: a re-issued delegation to the same node VID continues from its cursor, and a different node VID has no cursor, so the owner exports from 0. No special rule is needed.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

## Receipts sync to the owner

D5: every receipt the relay records, stage-1 refusals of `custody: owner` traffic included, is a `receipt` statement in the relay to owner change set, so the owner has one history.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}

## Erasure does not touch receipts

D6: a shred of owner-custody content changes nothing in the relay's receipts, because receipts hold no content.

- motivated_by:: [[decisions#Partial replication]]

## Statement ids are content hashes

D7: `Stmt.sid` is the hash of (graph, op, origin, originTx), which lean-tiramemsu (P14) must model; `merge_idempotent` cannot be proven without it.

- motivated_by:: [[constraints#Peer sync is file-wide]] {weight: primary}
