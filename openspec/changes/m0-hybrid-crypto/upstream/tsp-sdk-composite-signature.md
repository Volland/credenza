# Draft: tsp_sdk issue for a composite (hybrid) signature type

Status: **draft, not submitted.** To be opened by the maintainer against
`openwallet-foundation-labs/tsp`. Decided 2026-12-20 (adr:0022): Credenza signs TSP envelopes
with ML-DSA-65 now and proposes a composite type upstream.

Base: `tsp_sdk` 0.16.0 (crates.io).

## Title

Composite Ed25519 + ML-DSA-65 envelope signature (PQ/T hybrid)

## Body

`tsp_sdk` 0.16 already offers a PQ/T hybrid KEM (`MLKEM768-X25519`, X-Wing, HPKE KEM `0x647a`),
but envelope signatures are either `Ed25519` or `MlDsa65` (`SignatureType` 1 and 2 in
`cesr/packet.rs`). For long-lived records, a hybrid signature that stays secure if either
algorithm breaks matches the hybrid KEM.

Proposal:

- A third `SignatureType`, `Ed25519MlDsa65`, with its own CESR code. The signature is both
  signatures over the same signed bytes, each verified and both required: no fallback to one
  half. The signed bytes get a domain-separation prefix so that neither half verifies as a
  stand-alone Ed25519 or ML-DSA-65 envelope signature.
- A matching `VidSignatureKeyType` and secure-area `KeyType`, and a `did:peer` / `did:webvh`
  encoding of the composite verification key (two multikeys, or a composite multikey).
- Test vectors for the new code.

Open questions for the maintainers: the CESR code to use, whether the signature should follow
the IETF LAMPS composite-signature draft's message construction, and how a VID announces it.

Context: Credenza (https://github.com/Volland/credenza) already implements a composite
Ed25519 + ML-DSA-65 signature for its own objects and could contribute the implementation.
