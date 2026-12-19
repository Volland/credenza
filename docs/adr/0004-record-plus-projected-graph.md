---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Immutable record plus projected named graph, pinned contexts, proofs verified at ingest

## Context and Problem Statement

DWN stores records (blobs plus indexed descriptors). We want VCs and JSON-LD in a graph. Data Integrity proofs are computed over the RDF canonical form, and JOSE/SD-JWT proofs over bytes, so a graph alone can't re-verify or re-present a credential. JSON-LD expansion also needs `@context` resolution, which means remote fetches.

## Considered Options

<option id="graph-only" outcome="rejected">

Expand to quads and drop the original. Proofs can't be re-verified and credentials can't be re-presented.

</option>

<option id="record-only" outcome="rejected">

Bytes plus indexed metadata, as in DWN. This discards the reason for using tiramemsu.

</option>

<option id="record-plus-projection" outcome="chosen">

Each message becomes an immutable record node: CID, media type, protocol (URI and hash), author VID, original bytes (in the blob store, ADR 0007) and the proof verification result. Its expanded quads are projected into a named graph named by the record.

</option>

## Decision Outcome

Chosen option: "record-plus-projection". The rules that go with it:

- Each protocol pins its `@context` allowlist (URL → content hash), and contexts are never fetched. An unknown context means rejection.
- Proofs are verified once, at ingest, and the result is written as a layer on the record. Only verified credentials are projected, unless the protocol allows storing them under an unverified flag.
- `validFrom`/`validUntil` map to tiramemsu valid time, and superseding or retracting a record cascades to its graph.
- Data Integrity suites are first-class. JOSE/COSE and SD-JWT are verified over bytes and project only disclosed claims (later milestones, ADR 0015).

### Consequences

<consequence kind="good">

"Which credentials were valid on date X" is a plain `valid_at` view. Revocation is the existing retraction cascade.

</consequence>

<consequence kind="bad">

About 2× storage per credential. JSON-LD expansion and RDFC-1.0 become core dependencies that must build for wasm32. This is the riskiest dependency, and the M0 spike checks it.

</consequence>
