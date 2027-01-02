---
type: Decision
status: accepted
date: 2027-01-02
openspec: [tiramemsu-contract]
---
# Tiramemsu contract decisions

Decisions of the `m0-tiramemsu-contract` change: Credenza pins tiramemsu at a revision with filtered export and composite signed bundles, proves what it relies on from its own repository, and never accepts a downgraded bundle.

## Contract tests live in this repository

D1: `crates/cz-tiramemsu-contract` holds only tests, against the exact tiramemsu revision the workspace pins, so a bump that breaks filtered export, filtered merge or composite bundles fails here and not in `cz-sync`.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[constraints#Peer sync is file-wide]]

<option id="contract-tests-here" outcome="chosen">

Credenza proves the behaviour it relies on, on SQLite and redb, and the pin moves only with a green suite. The suite found two gaps in tiramemsu's filtered export before the pin: the membership rows did not travel, and the retraction of a member was lost.

</option>

<option id="trust-tiramemsu-tests" outcome="rejected">

Rely on tiramemsu's own tests: they test tiramemsu's intent, not Credenza's custody boundary.

</option>

## Closures spanning custody boundaries are excluded and reported

D2: a named-graph export leaves out, whole, any closure that reaches a statement outside the set, and lists its ids in `ChangeSet.excluded`, so the owner core can see what the relay will miss.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

<option id="exclude-and-report" outcome="chosen">

Never leaks owner-custody content; the relay misses at most a node-custody statement tied to owner-custody data, and the report makes it visible.

</option>

<option id="include-closure" outcome="rejected">

Include the whole closure: leaks owner-custody statements to the relay.

</option>

<option id="split-closure" outcome="rejected">

Split the closure: breaks tiramemsu's closure invariant (references resolve within a change set).

</option>

## Bundle acceptance is driven by the signer's key

D3: `accept_bundle` takes a composite signer only on a `/2` composite envelope (else `ProofTooWeak`) and a legacy classical peer on `/1`, tagged classical; `sign_bundle` always writes `/2` composite.

The envelope is signed with tiramemsu's own RFC 10073 context, so tiramemsu's verifier accepts it; the contract suite proves it.

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="key-driven" outcome="chosen">

The signer's key type decides: a composite signer can never be downgraded, and legacy classical peers keep working, tagged.

</option>

<option id="always-accept-v1" outcome="rejected">

Accept `/1` from anyone: a future break of Ed25519 forges bundles from every peer.

</option>

<option id="never-accept-v1" outcome="rejected">

Refuse `/1` entirely: cuts off pre-existing tiramemsu peers with no migration path.

</option>
