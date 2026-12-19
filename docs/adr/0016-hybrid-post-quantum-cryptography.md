---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Hybrid post-quantum cryptography from day one

## Context and Problem Statement

The store never forgets and re-verifies bitemporally, so a grant signed today must still mean something in 2040. Sealed mailbox blobs and change sets are exposed to harvest-now-decrypt-later. Every primitive in TSP, tiramemsu signed bundles, `did:webvh` and `eddsa-rdfc-2022` is classical.

## Considered Options

<option id="pure-pq" outcome="rejected">

ML-KEM and ML-DSA only. This relies entirely on young implementations and can't verify the existing Ed25519 VC ecosystem.

</option>

<option id="pq-confidentiality-only" outcome="rejected">

A hybrid KEM with classical signatures. Long-lived signatures stay vulnerable, which is the wrong trade for a never-forget store.

</option>

<option id="hybrid-everywhere" outcome="chosen">

- **Seals.** X-Wing (X25519 + ML-KEM-768) for every seal: TSP and sync change sets.
- **Our signatures.** Composite Ed25519 + ML-DSA-65 for every signature Credenza makes (inner messages, grants, protocols, policy, signed bundles, change sets), and both halves must verify.
- **VCs we issue.** A Data Integrity proof set of `eddsa-rdfc-2022` plus the W3C draft ML-DSA cryptosuite.
- **Inbound third-party VCs.** Classical proofs are accepted and tagged `proofStrength: classical`, and policy can require PQ.
- **Root keys.** Owner `did:webvh` update and pre-rotation keys are composite, optionally SLH-DSA.

</option>

## Decision Outcome

Chosen option: "hybrid-everywhere", with ML-DSA-65 rather than -44, because records are long-lived.

### Consequences

<consequence kind="bad">

About 7 KB of signature overhead per message.

</consequence>

<consequence kind="bad">

The tiramemsu signed-bundle envelope needs algorithm agility (`tiramemsu-signed-bundle/2`), an M0 prerequisite.

</consequence>

<consequence kind="risk">

The W3C ML-DSA cryptosuite, multikey codecs for ML-DSA in `did:webvh`, and `tsp_sdk` PQ support are drafts or unverified. M0 spikes them and pins versions. When a draft changes, a new suite id is added and the old one is kept for verification.

</consequence>

<consequence kind="good">

AES-SIV crypto-shredding with 256-bit keys needs no change.

</consequence>
