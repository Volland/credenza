---
type: Decision
status: accepted
date: 2026-12-20
openspec: [hybrid-signatures]
---
# M0 hybrid crypto decisions

Design decisions D1–D4 of the `m0-hybrid-crypto` change: the acceptance model, the composite encoding, the X-Wing seal and JCS.

## Lean acceptance model

Accepting a composite signature or an inbound proof set is decided by total functions in the verified Lean module `Credenza.Crypto.Accept`, mirrored by `cz-crypto::accept` and compared by the oracle's `accept` kind.

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[glossary#Proof strength]]

`acceptComposite` needs both halves; `acceptInbound` rejects any failing proof of a supported suite, ignores unsupported suites, and classifies the verified ones as classical, post-quantum or hybrid against the required strength.

<option id="reject-known-ignore-unknown" outcome="chosen">

A failing proof of a supported suite rejects the set; an unsupported suite is ignored. A stripped or broken post-quantum proof never silently downgrades a credential, and unknown future suites do not break existing credentials.

</option>

<option id="ignore-failing" outcome="rejected">

Classify only by proofs that verify: an attacker who corrupts the post-quantum proof downgrades the credential without any signal.

</option>

<option id="reject-any" outcome="rejected">

Any failing or unsupported proof rejects: breaks every credential carrying a suite Credenza does not implement.

</option>

## Composite signature encoding

A composite signature is an Ed25519 and an ML-DSA-65 signature over `"credenza/composite/v1\0" ‖ JCS(payload)`, framed as multicodec code, length and bytes, in multibase base58btc.

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "the encoding is permanent once persisted"}
- motivated_by:: [[glossary#Composite signature]]

Decoding is strict (two frames in order, fixed lengths, minimal varints, no trailing bytes). Keys use the same framing with the key codes `ed25519-pub` and `mldsa-65-pub`; the Ed25519 signature half uses the varsig `eddsa`. Multicodec has no ML-DSA signature code, so Credenza proposes `mldsa-65-sig` (0xd01211) upstream and keeps a private-use code until it merges; frozen vectors refuse private-use codes.

<option id="own-framing" outcome="chosen">

Credenza's own `credenza/composite/v1` framing over JCS: matches tiramemsu's JSON + JCS signed bundles, covers every object Credenza signs and needs no X.509/ASN.1 stack in wasm32.

</option>

<option id="ietf-composite" outcome="deferred">

The IETF LAMPS composite ML-DSA-65+Ed25519 signature: standard identifiers, but an X.509-oriented draft still changing. Re-evaluated at S3; switching before M1 persists a signature costs only the vectors.

</option>

<option id="di-proof-set" outcome="rejected">

Two independent Data Integrity proofs in a proof set: nothing binds them, so one can be stripped, and it does not apply to non-credential objects such as bundles.

</option>

## X-Wing seal

Payloads are sealed with X-Wing (draft-connolly-cfrg-xwing-kem-06) in HPKE base mode with HKDF-SHA256 and ChaCha20-Poly1305, info `credenza/seal/v1`, through RustCrypto `hpke`.

- motivated_by:: [[constraints#Post-quantum primitives]] {weight: primary}
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

<option id="xwing-hpke" outcome="chosen">

X-Wing in HPKE: ADR 0016's choice, with a standard AEAD framing and test vectors.

</option>

<option id="custom-kem-combiner" outcome="rejected">

A home-made X25519 + ML-KEM combiner: hand-rolls a primitive.

</option>

## Pinned JCS crate

JCS is `serde_json_canonicalizer` pinned, checked against RFC 8785 vectors and tiramemsu's signed bundles, with numbers outside the I-JSON range rejected as `NonCanonicalNumber`.

- motivated_by:: [[constraints#JSON canonicalization]] {weight: primary}

<option id="crate" outcome="chosen">

Pinned crate plus vectors: small, audited surface. The crate silently rounds large integers, so Credenza scans number literals first and refuses any integer value beyond ±(2^53 − 1) that RFC 8785 would print as an integer, in whatever notation (`50e16`), so every canonical output canonicalizes to itself.

</option>

<option id="own-jcs" outcome="rejected">

Our own JCS: number formatting is the hard part and is already solved.

</option>
