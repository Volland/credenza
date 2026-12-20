# hybrid-signatures Specification

## Purpose

Defines the hybrid post-quantum primitives Credenza uses for every signature and seal it makes — composite Ed25519 + ML-DSA-65 signatures and X-Wing seals — and the acceptance rules for proofs, including inbound classical credentials (adr:0016). Acceptance (composite acceptance and proof strength) is critical path and Lean-guided; the primitives are checked by known-answer vectors, not proofs.

## Requirements


### Requirement: Composite signature encoding
A composite signature SHALL be an RFC 10073 `id-MLDSA65-Ed25519-SHA512` signature over the JCS canonical form of the payload with the application context `credenza/v1`, its value `mldsaSig ‖ ed25519Sig` written as multibase base64url without padding (`u`). A composite public key SHALL be the multibase base58btc encoding of two frames, ML-DSA-65 then Ed25519, each `unsigned-varint(code) ‖ unsigned-varint(length) ‖ bytes` with the key codes of the pinned code table.

#### Scenario: Round trip
- **WHEN** a payload is signed with a composite key and the signature is decoded
- **THEN** the value holds an ML-DSA-65 then an Ed25519 signature and each verifies over the RFC 10073 message representative

#### Scenario: Key order does not matter
- **WHEN** the signed JSON payload is re-serialized with keys in another order and whitespace added
- **THEN** the composite signature still verifies

### Requirement: Composite decoding is strict
Decoding a composite signature SHALL fail with `MalformedSignature`, before any verification, for a multibase prefix other than `u`, base64url that is not canonical (padding, another alphabet, non-zero unused bits) or a value whose length is not 3373 bytes. Decoding a composite key SHALL fail the same way for a missing frame, a truncated or overlong length, a length other than the algorithm's fixed size, an unknown code, frames in the wrong order or trailing bytes.

#### Scenario: Malformed encoding
- **WHEN** a signature has another multibase prefix, padding or a non-canonical last character
- **THEN** decoding fails with `MalformedSignature` and nothing is verified

#### Scenario: Stripped post-quantum half
- **WHEN** the ML-DSA-65 signature of a valid composite signature is removed, leaving the 64-byte Ed25519 signature
- **THEN** decoding fails with `MalformedSignature` and nothing is verified

#### Scenario: Trailing bytes
- **WHEN** one byte is appended after the Ed25519 signature
- **THEN** decoding fails with `MalformedSignature`

### Requirement: Both halves must verify
A decoded composite signature SHALL be accepted only when both its Ed25519 half and its ML-DSA-65 half verify under the matching halves of the signer's composite key (`acceptComposite`); a signature with a failing half SHALL be rejected with `SignatureInvalid`.

#### Scenario: Corrupted classical half
- **WHEN** one byte of the Ed25519 half is flipped
- **THEN** verification fails with `SignatureInvalid`

#### Scenario: Corrupted post-quantum half
- **WHEN** one byte of the ML-DSA-65 half is flipped
- **THEN** verification fails with `SignatureInvalid`

#### Scenario: Machine-checked composite acceptance
- **WHEN** the proofs library builds
- **THEN** `composite_needs_both` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential composite acceptance
- **WHEN** the oracle runs generated `accept` cases over every combination of valid and invalid halves
- **THEN** Rust and the Lean model agree on every result

### Requirement: Domain separation
A half of a composite signature SHALL NOT verify as a stand-alone Ed25519 or ML-DSA-65 signature over the bare JCS payload, and a stand-alone signature over the bare payload SHALL NOT be accepted as a half.

#### Scenario: Lifted Ed25519 half
- **WHEN** the Ed25519 half is checked as an ordinary Ed25519 signature over the bare JCS payload
- **THEN** verification fails

#### Scenario: Stand-alone signature as a half
- **WHEN** a stand-alone ML-DSA-65 signature over the bare JCS payload, with an empty context, takes the place of the ML-DSA-65 half of a composite signature
- **THEN** verification fails with `SignatureInvalid`

### Requirement: Frozen vectors use pinned codes
Composite signature and key vectors SHALL be frozen, and composite keys SHALL be handed to any component that persists or publishes them, only with codes from the pinned code table; the vector check SHALL fail when a frozen vector uses a code from the multicodec private-use range.

#### Scenario: Private-use code in a frozen vector
- **WHEN** a frozen composite vector's key has an ML-DSA-65 frame whose code is in the private-use range
- **THEN** the vector check fails and names the vector and code

### Requirement: X-Wing seal
Sealing SHALL use HPKE base mode (RFC 9180) with the X-Wing KEM at the pinned draft revision, HKDF-SHA256 and ChaCha20-Poly1305; opening SHALL fail with `OpenFailed` for a wrong recipient key, a modified encapsulated key, a modified ciphertext or modified associated data.

#### Scenario: Round trip
- **WHEN** a payload is sealed to a recipient's X-Wing public key with associated data and opened with the matching private key and the same associated data
- **THEN** the original payload is returned

#### Scenario: Tampered ciphertext
- **WHEN** one byte of the ciphertext is flipped before opening
- **THEN** opening fails with `OpenFailed`

#### Scenario: Wrong recipient key
- **WHEN** a sealed payload is opened with another recipient's X-Wing private key
- **THEN** opening fails with `OpenFailed`

#### Scenario: Modified associated data
- **WHEN** a sealed payload is opened with associated data that differs by one byte
- **THEN** opening fails with `OpenFailed`

### Requirement: Known-answer vectors
Every primitive SHALL pass its published known-answer vectors — NIST ACVP for ML-DSA-65 (deterministic variant) and ML-KEM-768, the X-Wing vectors of the pinned draft revision, RFC 8032 for Ed25519, RFC 8785 for JCS, RFC 10073 Appendix E for the composite signature — and Credenza's frozen composite vectors, on native and wasm32 targets.

#### Scenario: Vectors on wasm32
- **WHEN** the vector tests run under a wasm32 test runner
- **THEN** every vector passes with the same results as natively

### Requirement: Failing proofs reject the set
Each proof of an inbound proof set SHALL be checked as `verified`, `failed` or `unsupported` (a suite Credenza does not implement); a set with any `failed` proof SHALL be rejected with `SignatureInvalid`, `unsupported` proofs SHALL be ignored, and a set with no `verified` proof SHALL be rejected with `NoVerifiedProof`.

#### Scenario: Broken post-quantum proof next to a valid classical one
- **WHEN** a credential has a verified `eddsa-rdfc-2022` proof and an ML-DSA proof of a supported suite that fails verification
- **THEN** acceptance fails with `SignatureInvalid` under every required strength

#### Scenario: Unsupported suite ignored
- **WHEN** a credential has a verified `eddsa-rdfc-2022` proof and a proof of a suite Credenza does not implement
- **THEN** the result is the same as for the `eddsa-rdfc-2022` proof alone

#### Scenario: Only unsupported proofs
- **WHEN** every proof of a credential is of an unsupported suite
- **THEN** acceptance fails with `NoVerifiedProof`

#### Scenario: Machine-checked failing proofs
- **WHEN** the proofs library builds
- **THEN** `failed_rejects`, `unsupported_ignored` and `none_verified_rejects` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential failing proofs
- **WHEN** the oracle runs generated proof sets with random mixes of verified, failed and unsupported proofs
- **THEN** Rust and the Lean model agree on every result

### Requirement: Proof strength of inbound proofs
A proof set with no failed proof and at least one verified proof SHALL be classified, over its verified proofs, `hybrid` when it has classical and post-quantum ones, `postQuantum` when only post-quantum and `classical` when only classical; acceptance under a required strength SHALL fail with `ProofTooWeak` when the classification is lower in the strict order `classical < postQuantum < hybrid`.

#### Scenario: Classical credential under a hybrid requirement
- **WHEN** a credential with only a verified `eddsa-rdfc-2022` proof is checked with required strength `hybrid`
- **THEN** acceptance fails with `ProofTooWeak` and the classification is `classical`

#### Scenario: Post-quantum only under a hybrid requirement
- **WHEN** a credential with only a verified ML-DSA proof is checked with required strength `hybrid`
- **THEN** acceptance fails with `ProofTooWeak`

#### Scenario: Machine-checked strength order
- **WHEN** the proofs library builds
- **THEN** `strength_monotone` and `accept_respects_order` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential strength classification
- **WHEN** the oracle runs generated proof sets of verified proofs of both classes under every required strength
- **THEN** Rust and the Lean model agree on classification and acceptance

### Requirement: Acceptance cases in the oracle
The `accept` case kind SHALL be registered with the differential oracle, with coverage buckets for every combination of composite halves and for every outcome of inbound acceptance (`hybrid`, `postQuantum`, `classical`, `ProofTooWeak`, `SignatureInvalid`, `NoVerifiedProof`).

#### Scenario: Missing acceptance bucket
- **WHEN** a generator change stops producing `NoVerifiedProof` outcomes
- **THEN** the oracle run fails naming the empty bucket

### Requirement: Secret key hygiene
Private keys and shared secrets SHALL be zeroized on drop, SHALL NOT implement `Debug` or `Display` with their value, SHALL be compared in constant time and SHALL never be serialized by any public API.

#### Scenario: Debug output of a key
- **WHEN** a composite private key is formatted with `{:?}`
- **THEN** the output contains no key bytes

#### Scenario: Zeroize on drop
- **WHEN** the crate's tests compile a static assertion that every private-key and shared-secret type implements `ZeroizeOnDrop`
- **THEN** compilation succeeds, and fails if any such type loses the bound
