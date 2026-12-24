---
status: accepted
date: 2026-12-24
decision-makers: [Volodymyr Pavlyshyn]
---
# TSP envelopes signed with ML-DSA-65 until TSP has a composite signature

## Context and Problem Statement

ADR 0016 makes every signature Credenza produces a composite Ed25519 + ML-DSA-65 signature, and ADR 0011 puts TSP on the OpenWallet Foundation `tsp_sdk`. Spike S2 (m0-hybrid-crypto, 2026-12-20) found that `tsp_sdk` 0.16.0 already seals with X-Wing, the same KEM as Credenza's own seal. It signs an envelope with exactly one key, Ed25519 or ML-DSA-65, and its CESR signature codes are a closed set, so a composite envelope signature needs a change to the TSP wire format upstream.

This record amends adr:0016 (which signatures are composite) and adr:0011 (which `tsp_sdk` suites Credenza uses).

## Considered Options

<option id="ml-dsa-envelope" outcome="chosen">

Use `tsp_sdk` with its post-quantum suites as they are: X-Wing (HPKE-Base, KEM `0x647a`) for the seal and ML-DSA-65 for the envelope signature. The composite signature lives on the author-signed inner message (ADR 0013), which carries everything that must be verifiable for decades. Propose a composite signature type upstream and switch to it once it exists.

</option>

<option id="ed25519-envelope" outcome="rejected">

Sign envelopes with Ed25519 for interoperability with classical TSP peers. The envelope would be the one classical signature left in the stack, with nothing gained that the composite inner signature does not already give.

</option>

<option id="fork-composite" outcome="rejected">

Fork `tsp_sdk` and add a composite signature type now. It keeps ADR 0016 literal, but Credenza would carry a private TSP wire format, readable by no other TSP implementation, until upstream merges it.

</option>

## Decision Outcome

Chosen option: "ml-dsa-envelope", because the envelope signature only authenticates a hop and is checked once on receipt, while long-lived proof comes from the composite inner signature; ML-DSA-65 keeps the envelope post-quantum without forking the protocol.

- amends:: [[adr:0016]]
- amends:: [[adr:0011]]

### Consequences

<consequence kind="good">

Seal and envelope are both post-quantum today with the unmodified upstream SDK (`tsp_sdk = "=0.16.0"`, `features = ["pq"]`), on wasm32, iOS and Android.

</consequence>

<consequence kind="bad">

The envelope signature is not hybrid: a flaw in ML-DSA-65 alone would expose envelope authentication, though not the composite inner signature.

</consequence>

<consequence kind="risk">

Peers whose `tsp_sdk` is built without `pq` cannot verify ML-DSA-65 envelopes. Credenza endpoints are always built with `pq`.

</consequence>

## More Information

Spike S2 results: `openspec/changes/archive/2026-12-20-m0-hybrid-crypto/design.md`, "Spike results". Upstream proposal draft: `openspec/changes/archive/2026-12-20-m0-hybrid-crypto/upstream/tsp-sdk-composite-signature.md`.
