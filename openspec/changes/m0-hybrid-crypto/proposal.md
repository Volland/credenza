# Proposal

## Why

ADR 0016 makes Credenza post-quantum from day 1: X-Wing for every seal and composite Ed25519 + ML-DSA-65 for every signature it makes, both halves verified, and classical inbound proofs accepted only as tagged `classical`. The store never forgets, so whatever signature encoding is first persisted must stay verifiable for decades; getting the framing, the domain separation or the acceptance rule wrong cannot be fixed later. The author-signature flag that `m0-authz-model` takes as input (`authorSigOk`) is produced by this capability. Two unknowns also block M2: whether `tsp_sdk` builds for wasm32 and can carry hybrid suites, and how the W3C ML-DSA Data Integrity draft and `did:webvh` handle ML-DSA keys.

## What Changes

- **`cz-crypto`.** Composite Ed25519+ML-DSA-65 signatures over domain-separated JCS bytes with strict framing; X-Wing HPKE seal/open; composite multikey; JCS; known-answer vectors on native and wasm32; secret hygiene; fuzz targets for every decoder.
- **Acceptance model (Lean-guided).** `Credenza.Crypto.Accept`: `acceptComposite`, inbound proof checks (`verified | failed | unsupported`), `strength` and `acceptInbound`, with theorems; Rust mirror in `cz-crypto::accept`; the `accept` case kind registered with the oracle.
- **Spikes.** S2 (`tsp_sdk` on wasm32 and its PQ suites) and S3 (W3C ML-DSA DI cryptosuite draft and ML-DSA multikey in `did:webvh`), each reported in `design.md`; a result that changes a decision becomes an amending ADR in this change.

## M0 sequence

Third of five M0 changes: `m0-toolchain` → `m0-authz-model` → **`m0-hybrid-crypto`** (in parallel with `m0-pinned-jsonld`) → `m0-tiramemsu-contract`. Depends on `m0-toolchain` and on the oracle of `m0-authz-model`. `m0-tiramemsu-contract` depends on this change's composite signatures.

## Trust assumption

Not applicable to stored data in this change: nothing is stored. Private keys live in the process that signs; `cz-crypto` never serializes them (adr:0014 keeps owner keys out of agents and the relay).

## Capabilities

### New Capabilities

- `hybrid-signatures`: composite signatures and X-Wing seals, their encodings, and acceptance rules. **Mixed.** The acceptance requirements ("Both halves must verify", "Failing proofs reject the set", "Proof strength of inbound proofs") are critical path and Lean-guided, with `Machine-checked` and `Differential` scenarios, because they decide what Credenza believes. The primitives and encodings are ordinary, covered by known-answer vectors, round-trip and negative tests and fuzzing, because a Lean model of the cryptography is out of scope.

### Modified Capabilities

None. The `accept` case kind is added through the oracle's kind registry, without modifying `differential-oracle`'s requirements.

## Impact

**ADRs realized:** adr:0016 (primitives and acceptance). Spike results may amend adr:0016 and adr:0011 (`amends::`).

**Docs (tg.md):**
- `[[decisions#Hybrid post-quantum crypto]]`, `[[decisions#Author-signed messages]]`, `[[decisions#VID methods and TSP stack]]`.
- `[[glossary#Composite signature]]`, `[[glossary#Proof strength]]`.
- New `hybrid-signatures` section in `tg.md/architecture.md`.

**Binding constraints:**
- `[[constraints#Post-quantum primitives]]`
- `[[constraints#JSON canonicalization]]`
- `[[constraints#W3C Verifiable Credentials and Data Integrity]]`
- `[[constraints#did:webvh]]`
- `[[constraints#TSP wire protocol]]`
- `[[constraints#WebAssembly host limits]]`

**Requirements added:**
- `[[openspec:hybrid-signatures#Both halves must verify]]`, `[[openspec:hybrid-signatures#Failing proofs reject the set]]`, `[[openspec:hybrid-signatures#Proof strength of inbound proofs]]`, `[[openspec:hybrid-signatures#Composite decoding is strict]]`, `[[openspec:hybrid-signatures#Composite signature encoding]]`, `[[openspec:hybrid-signatures#Frozen vectors use pinned codes]]`, and the rest of `specs/hybrid-signatures/spec.md`.

**Code:** fills `crates/cz-crypto`; adds `lean/src/Credenza/Crypto/Accept.lean`, `lean/CredenzaProofs/Crypto/*`, the `accept` kind in `lean/oracle/kinds.toml` and the oracle codec.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P3 | `tsp_sdk` version that builds for wasm32 and exposes or accepts hybrid KEM/signature suites | OpenWallet Foundation upstream; spike owner here | exact crate version pinned, or a fork pinned by commit with an upstream PR link |
| P5 | W3C ML-DSA Data Integrity cryptosuite draft, ML-DSA multikey and signature multicodec codes, X-Wing draft revision | W3C CCG / multiformats / IRTF CFRG | URL, date or revision and codes pinned in `design.md` |

P3 is needed only to close spike S2 and blocks M2, not this change's archive: if S2 finds no hybrid suite, the fallback ADR is the outcome.

P3 status (2026-12-20, spike S2): `tsp_sdk` `=0.16.0` from crates.io, features `pq` without `async`; builds for wasm32, iOS and Android; hybrid KEM (X-Wing) built in, no composite signature suite (design "Spike results").

P5 status (2026-12-20, spike S3): W3C *Quantum-Resistant Cryptosuites* `w3c/vc-di-quantum-resistant` @ `7024c66e` (2026-12-14), suite `mldsa65-rdfc-2024`; multicodec table @ `7765808c` (2026-12-17) with key codes `mldsa-65-pub` 0x1211 and `ed25519-pub` 0xed, both registered; X-Wing `draft-connolly-cfrg-xwing-kem-06`. Composite signatures follow RFC 10073 (November 2026) and need no signature code (design D2, revised).

**Dependencies:** RustCrypto `ml-dsa`, `ml-kem`, `sha2`, `hkdf`, `chacha20poly1305`; `ed25519-dalek` 3.0 (amended from 2.2 on 2026-12-20: 3.0 shares digest 0.11, signature 3 and rand_core 0.10 with the PQ crates, so cz-crypto carries one RustCrypto generation); `x25519-dalek` 3.0; `hpke` (0.15 implements X-Wing through RustCrypto `x-wing`); `zeroize`, `subtle`, `secrecy`; `serde_json_canonicalizer`; `bs58` (keys) and `base64ct` (RFC 10073 signatures) — all pinned exactly (`=x.y.z`) while the PQ crates are pre-1.0.

**Reversibility:** the composite encoding is irreversible once a signature is persisted. Nothing is persisted in M0; vectors are frozen only after the codes are pinned (requirement "Frozen vectors use pinned codes"), and M1 must not persist composite signatures before that.

## Non-goals

- A Lean model of Ed25519, ML-DSA, ML-KEM, X-Wing or JCS.
- Credential proofs (`eddsa-rdfc-2022`, ML-DSA DI suites) as a production feature: M1 ingest. S3 only proves feasibility.
- TSP transport integration: M2. S2 only answers feasibility.
- SD-JWT, JOSE/COSE, `ecdsa-sd`, BBS, SLH-DSA root keys: later.
