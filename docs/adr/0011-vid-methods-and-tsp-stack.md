---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# did:webvh owners, did:web(vh) nodes, did:peer:2 pairwise VIDs, bitemporal DID cache, tsp_sdk

## Context and Problem Statement

TSP is agnostic about identifiers, but rotation, re-verifying old grants, portability between relays and operating cost all depend on the VID method.

## Considered Options

<option id="did-web-only" outcome="rejected">

`did:web` everywhere. It has no rotation history, so an old grant can't be proven signed by a then-valid key.

</option>

<option id="did-peer-only" outcome="rejected">

`did:peer` everywhere. Third parties can't resolve it, and there's no public owner identity.

</option>

<option id="per-role" outcome="chosen">

- Owner: `did:webvh` (verifiable history, pre-rotation, portable).
- Node: `did:web` or `did:webvh` on the relay's domain.
- Agent sub-identities and pairwise relationships: `did:peer:2`, created in the TSP handshake.

The TSP stack is the OpenWallet Foundation `tsp_sdk` crate.

</option>

## Decision Outcome

Chosen option: "per-role". Resolved DID documents are stored as records with valid time taken from the `did:webvh` log, so key resolution is bitemporal: a signature is checked against the key that was valid when it was made. Routes for nested TSP are published in the owner's DID document.

### Consequences

<consequence kind="good">

Rotating keys never invalidates history. A compromised key's later signatures fail while its earlier ones still verify.

</consequence>

<consequence kind="risk">

`tsp_sdk` support for wasm32 and for post-quantum suites (ADR 0016) is unverified, and the M0 spike checks it.

</consequence>
