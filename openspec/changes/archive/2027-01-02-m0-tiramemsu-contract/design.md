# Design

## Context

See proposal.md (Why, Trust assumption). tiramemsu (`../tiramemsu`) already specifies `Db::export_changes(since_t, filter)` over the local range `(since_t, last_t]` with whole-closure filtering, and `Tx::merge`, which records merged statements at the receiver's transaction time and links them to their origin transaction with `tm:mergedFrom` (`openspec/specs/memory-merge`). P1 adds a named-graph filter with custody-safe closure handling; P2 adds an algorithm-agile bundle envelope.

## Goals / Non-Goals

**Goals:**
- A pinned tiramemsu revision whose filtered export and composite bundles Credenza has tested from its own repository.
- A bundle acceptance rule that cannot be downgraded.

**Non-Goals:**
- Sync transport and scheduling (M3).

## Decisions

### D1. Contract crate

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[constraints#Peer sync is file-wide]]

`cz-tiramemsu-contract` (`publish = false`) depends on tiramemsu by `git = "…", rev = "<commit>"` and contains only tests:
- **Filtered export:** files on SQLite and redb with G1 (node custody), G2 (owner custody), the default graph and a closure spanning G1/G2; export for `{G1}` from several cursors; assert the exact event set, the reported closure ids, and the absence of any G2 or default-graph statement.
- **Filtered merge:** merge into a fresh peer; compare the (canonical id, content, valid time, retracted, retraction kind) sets of G1; compare valid-time as-of reads at boundary times; check `tm:mergedFrom` and that the peer's transaction time is the merge's; a seeded commit-time failure leaves the cursor unchanged.
- **Bundles:** `/2` composite with each half corrupted; `/1` corpus envelopes verify with the same key id.

<option id="contract-tests-here" outcome="chosen">

Contract tests in this repository against the pinned revision: Credenza proves the behaviour it relies on, and a tiramemsu bump that breaks it fails here.

</option>

<option id="trust-upstream-tests" outcome="rejected">

Rely on tiramemsu's own tests: they test tiramemsu's intent, not Credenza's custody boundary.

</option>

### D2. Closures spanning custody boundaries

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

tiramemsu filters drop only whole closures. For a closure with statements in and out of the graph set, P1 excludes the whole closure and reports its id, so the owner core can see what the relay will miss.

<option id="exclude-and-report" outcome="chosen">

Exclude and report: never leaks owner-custody content; the relay misses at most a node-custody statement tied to owner-custody data, and the report makes it visible.

</option>

<option id="include-closure" outcome="rejected">

Include the whole closure: leaks owner-custody statements to the relay.

</option>

<option id="split-closure" outcome="rejected">

Split the closure: breaks tiramemsu's closure invariant (references resolve within a change set).

</option>

### D3. Bundle acceptance

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

A function `accept_bundle(envelope, signer_key) -> Result<Verified, BundleError>` in `cz-crypto::bundle`: if `signer_key` is composite, only `/2` with `alg = "Ed25519+ML-DSA-65"` is accepted, both halves verified via tiramemsu's verifier, otherwise `ProofTooWeak`; if `signer_key` is classical (a legacy peer), `/1` is accepted and the result is tagged `classical`, as for inbound VCs (`hybrid-signatures#Proof strength of inbound proofs`). Signing always produces composite `/2`.

<option id="key-driven" outcome="chosen">

The signer's key type decides: a composite signer can never be downgraded, and legacy classical peers keep working, tagged.

</option>

<option id="always-accept-v1" outcome="rejected">

Accept `/1` from anyone: a future break of Ed25519 forges bundles from every peer.

</option>

<option id="never-accept-v1" outcome="rejected">

Refuse `/1` entirely: cuts off pre-existing tiramemsu peers with no migration path.

</option>

## Risks / Trade-offs

- **P1/P2 slip.** → Only this change waits; the rest of M0 archives independently.
- **Closure exclusion hides node-custody data from the relay.** → Reported ids let M3 decide (re-model the protocol, or accept the gap).
- **tiramemsu bump changes merge semantics.** → Contract tests fail; the pin moves only with a green contract suite.

## Migration Plan

None in Credenza. P1 and P2 are additive in tiramemsu.

## Open Questions

- Whether `accept_bundle` belongs in `cz-crypto` or a future `cz-sync` crate; `cz-crypto::bundle` until M3 creates sync code.
