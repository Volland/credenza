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

A composite signature is an RFC 10073 `id-MLDSA65-Ed25519-SHA512` signature over `JCS(payload)` with context `credenza/v1`, written as multibase base64url of `mldsaSig ‖ ed25519Sig`.

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "the encoding is permanent once persisted"}
- motivated_by:: [[glossary#Composite signature]]

Decoding is strict (prefix `u`, canonical base64url, exactly 3373 bytes). Keys are two multicodec frames in RFC order, `mldsa-65-pub` then `ed25519-pub`, both registered; frozen vectors refuse private-use codes. The own framing came first and was replaced on 2026-12-20, when spike S3 found the IETF draft published as RFC 10073 before anything was persisted.

<option id="own-framing" outcome="rejected">

Credenza's own `credenza/composite/v1` framing over JCS, each half a multicodec frame: not interoperable, and its ML-DSA signature code was never registered.

</option>

<option id="ietf-composite" outcome="chosen">

RFC 10073 composite ML-DSA-65 + Ed25519 over JCS: a standard algorithm with published vectors; its fixed signature layout needs no X.509/ASN.1 stack in wasm32, and its prefix, label and context bind both halves to the composite.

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

## serde_json reserved keys are refused

Object keys starting with `$serde_json::private::` are refused as invalid JSON at any depth, so canonicalization gives the same result whichever serde_json features a build unifies.

- motivated_by:: [[decisions-crypto#Pinned JCS crate]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]

serde_json reads an object whose first key is `$serde_json::private::RawValue` as a raw value once `raw_value` is on, which `cz-ingest` enables. Canonical order sorts that key first, so nightly fuzzing (2026-12-25, `fuzz/fuzz_targets/jcs.rs`) found a document that canonicalized but whose canonical bytes did not parse. No Credenza document uses the namespace; `crates/cz-crypto/tests/jcs_rfc8785.rs` replays the input.
