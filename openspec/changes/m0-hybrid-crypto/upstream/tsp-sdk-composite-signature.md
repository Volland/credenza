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

- A third `SignatureType`, `MlDsa65Ed25519`, with its own CESR code, following RFC 10073
  `id-MLDSA65-Ed25519-SHA512` (November 2026): both halves sign the RFC's message
  representative (prefix, label, context, SHA-512 of the signed bytes), each is verified and
  both are required, with no fallback to one half. The RFC's prefix and label keep either half
  from verifying as a stand-alone Ed25519 or ML-DSA-65 envelope signature.
- A matching `VidSignatureKeyType` and secure-area `KeyType`, and a `did:peer` / `did:webvh`
  encoding of the composite verification key (two multikeys, or a composite multikey).
- Test vectors for the new code, besides RFC 10073 Appendix E.

Open questions for the maintainers: the CESR code to use, the RFC 10073 context string for
TSP envelopes, and how a VID announces it.

Context: Credenza (https://github.com/Volland/credenza) already implements RFC 10073
`id-MLDSA65-Ed25519-SHA512` for its own objects (passing the RFC's vectors) and could contribute
the implementation.
