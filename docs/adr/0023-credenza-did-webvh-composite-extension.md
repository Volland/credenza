---
status: accepted
date: 2026-12-20
decision-makers: [Volodymyr Pavlyshyn]
---
# Owner did:webvh logs signed with composite keys through a Credenza extension

## Context and Problem Statement

ADR 0016 makes owner `did:webvh` update and pre-rotation keys composite (Ed25519 + ML-DSA-65), and ADR 0011 makes `did:webvh` the owner DID method. Spike S3 (m0-hybrid-crypto, 2026-12-20) found that did:webvh v1.0 permits exactly `eddsa-jcs-2022` for log-entry and witness proofs and that a conforming resolver MUST reject any other cryptosuite, so a composite update key cannot appear in a conforming log. The owner DID is the root of every grant chain and of bitemporal key resolution, so its log is the longest-lived signature Credenza depends on.

This record amends adr:0011 (how owner DIDs are written and resolved); it keeps adr:0016's rule for root keys as written.

## Considered Options

<option id="credenza-extension" outcome="chosen">

A Credenza extension of did:webvh 1.0 for owner DIDs. The log keeps the 1.0 structure (SCID, `entryHash`, `versionId`, `versionTime`, pre-rotation `nextKeyHashes` with SHA-256 multihash, witnesses) and changes only what the composite key requires:

- `parameters.method` is `did:webvh:1.0+credenza-composite-v1`, so a standard resolver stops at its first check with an unsupported method version, not later on a cryptosuite;
- `updateKeys` and the keys `nextKeyHashes` commit to are composite Multikeys (design D2 of m0-hybrid-crypto);
- log-entry and witness proofs are `DataIntegrityProof` with cryptosuite `credenza-composite-jcs-v1`: the composite signature over the JCS of `{"proof": <proof configuration>, "entry": <entry without proof>}`, both halves required.

Credenza's resolver accepts standard did:webvh 1.0 logs (third-party DIDs) and this extension (owner DIDs).

</option>

<option id="ed25519-prerotation" outcome="rejected">

Conforming did:webvh 1.0 with Ed25519 update keys and mandatory pre-rotation, switching to a post-quantum suite once the method admits one. Interoperable, but the owner's key history would rest on Ed25519 alone until an upstream method version exists.

</option>

<option id="composite-attestation" outcome="rejected">

Conforming logs plus a composite attestation of each `entryHash` published as a Credenza record. Post-quantum assurance only for Credenza verifiers, at the cost of a second channel that has to stay in step with the log.

</option>

## Decision Outcome

Chosen option: "credenza-extension", because root keys stay composite as ADR 0016 requires, the log format stays recognisably did:webvh, and the method-version marker makes the incompatibility explicit rather than a late proof failure.

- amends:: [[adr:0011]]

### Consequences

<consequence kind="good">

Owner key history is hybrid from the first log entry; nothing about it depends on Ed25519 alone.

</consequence>

<consequence kind="bad">

Standard did:webvh resolvers cannot resolve Credenza owner DIDs; parties that are not Credenza endpoints need Credenza's resolver (or a future method version) to verify an owner's keys.

</consequence>

<consequence kind="risk">

The extension is Credenza's own until did:webvh admits a post-quantum suite; a later standard may differ, and moving to it is a key rotation into a new method version.

</consequence>

## More Information

Spike S3 results: `openspec/changes/archive/2026-12-20-m0-hybrid-crypto/design.md`, "Spike results". did:webvh v1.0: `https://identity.foundation/didwebvh/v1.0/` (repository `decentralized-identity/didwebvh` @ `b471e09b`, 2026-12-17). Resolution with this extension is implemented where DID resolution lands (M1); the spike records the specification gap.

Reviewed by Volodymyr Pavlyshyn on 2026-12-22 and accepted as written, when carving `m1-storage-ingest` brought owner DID creation into M1 (requirement identity-resolution "Owner DIDs use the composite log extension").
