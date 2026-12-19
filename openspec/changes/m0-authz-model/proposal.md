# Proposal

## Why

Credenza's security rests on one decision: should a message be admitted, refused, or kept only as a receipt? That decision combines protocol `$actions`, grant chains with attenuation and revocation, restrict-only policy, custody routing and author/sender binding (adr:0003, adr:0005, adr:0006, adr:0009, adr:0013). An error there leaks data or admits forged writes, and a mistake in its vocabulary (which clock a grant is judged by, what the relay can observe, what a relay grant is) would force every later proof to be redone.

ADR 0017 says this decision is modelled and proven in Lean 4 before any Rust implements it. Nothing can be built safely in M1 (embedded core) until the decision core exists twice, as a Lean model and as a Rust crate, with proofs, and the two agree under a differential oracle.

## What Changes

- **Authorization model.** The critical path as a Lean model in verified modules (`Credenza.Authz.*`) with theorems: relationship gating, envelope observability and precedence, author-signature and author binding (owner delegation or author relay grant, adr:0019), protocol action rules, witness soundness and priority, attenuation including grant conditions and filters, depth bound, node-time windows, timestamped revocation cascade, restrict-only policy, closed refusal reasons, custody routing on the envelope, and the grantee view.
- **Rust refinement.** `cz-model` (serde mirrors of the Lean types) and `cz-authz` (`decide`, `route`, `visible`), pure, no I/O, wasm32.
- **Differential oracle.** A JSON-lines case format with a case-kind registry, the Lean `cz-oracle` executable and the Rust harness `cz-oracle`, generated (proptest) and recorded cases, coverage buckets, regression capture and expiring deviations.
- **ADR 0019** (relay grants: owner delegation or author-issued), amending adr:0013 and adr:0006.

## M0 sequence

Second of five M0 changes: `m0-toolchain` → **`m0-authz-model`** → `m0-hybrid-crypto` and `m0-pinned-jsonld` → `m0-tiramemsu-contract`. Depends on `m0-toolchain` (workspace, `policy-check`, theorem index). `m0-hybrid-crypto` registers the `accept` case kind with this oracle.

## Trust assumption

- **Relay.** For a message sealed to the node VID (node custody), the relay sees plaintext and runs the full decision. For a message sealed to the owner VID, the relay sees only the TSP envelope (sender, receiver, size) and decides from it alone; the model's `route` takes `sealedTo` and the relay theorem holds without reading protocol or path (adr:0003).
- **Owner core.** Sees plaintext of everything addressed to the owner.
- **Inputs set by the node.** `Message.at` is node time; `sealedTo` comes from the envelope; `authorSigOk` and `Grant.proofOk` come from verification at ingest; facts come from M1's predicate engine. The guarantees are stated "given these inputs".

## Capabilities

### New Capabilities

- `authorization-model`: the admission decision over protocols, grants, policy, custody, relationships and authorship, and the grantee view. **Critical path, Lean-guided**, because it is the one decision that leaks data or admits forged writes when wrong. Every requirement has `Machine-checked` and `Differential` scenarios.
- `differential-oracle`: the case format and kind registry, the two runners, generators and corpora, comparison, regression capture and deviations. Ordinary capability: it is the checking tool for the critical path, tested by its own scenarios.

### Modified Capabilities

None.

## Impact

**ADRs realized:**
- adr:0017: the model, theorems and oracle for authorization.
- adr:0006, adr:0009, adr:0003, adr:0013, adr:0005 (`$actions`): as a decision model, with no storage or network.
- adr:0019 (new, proposed in this change): `amends:: adr:0013`, `amends:: adr:0006`. Without it the change would contradict adr:0006 (owner-rooted chains) while realizing adr:0013 (relay grant "from the author").

**Docs (tg.md):**
- `[[decisions#Grants as VCs]]`, `[[decisions#Restrict-only policy]]`, `[[decisions#Node VID and custody]]`, `[[decisions#Author-signed messages]]`, `[[decisions#Layered protocols]]`, `[[decisions#Lean-guided specification]]`, `[[decisions#Relay grants]]`.
- `[[glossary#Relay grant]]`, `[[glossary#Node time]]`, `[[glossary#Grantee view]]`, `[[glossary#Stage]]`, `[[glossary#Attenuation]]`.
- New sections in `tg.md/architecture.md` for both capabilities, listed in its `openspec:` frontmatter.

**Binding constraints:**
- `[[constraints#TSP wire protocol]]` (what the relay can observe of a sealed message)
- `[[constraints#Tiramemsu never forgets]]` (revoked writes kept and flagged, hence timestamped revocation)
- `[[constraints#WebAssembly host limits]]`

**Requirements added:** every requirement in `specs/*/spec.md`, including:
- `[[openspec:authorization-model#Author bound to sender]]`
- `[[openspec:authorization-model#Grant validity is judged at node time]]`
- `[[openspec:authorization-model#Revocation cascades]]`
- `[[openspec:authorization-model#Relay never projects owner-custody messages]]`
- `[[openspec:authorization-model#Policy only restricts]]`
- `[[openspec:differential-oracle#Results compared canonically]]`

**Code:**
- New: `lean/src/Credenza/Authz/*`, `lean/CredenzaProofs/Authz/*`, `lean/tools/Oracle/*`, `lean/oracle/`.
- Fills `crates/cz-model`, `crates/cz-authz`, `crates/cz-oracle`.

**Prerequisites outside this repository:** none beyond those of `m0-toolchain`.

**Dependencies:** `serde`, `serde_json`, `serde_json_canonicalizer` (JCS for result comparison), `proptest` 1.11, all pinned exactly.

**Rollback:** greenfield; revert the change. ADR 0019 stays `proposed` until this change is archived.

## Non-goals

- **M1:** storage, the ingest pipeline that sets `at`, `authorSigOk`, `proofOk` and `sealedTo`; computing facts; the protocol compiler; receipts for refusals; `post`-stage effects (retention, forwarding, notifications).
- **M2:** TSP transport, DID resolution and its failures (unresolvable or rotated DIDs), replay protection and dedup by message hash (adr:0012), message size limits at the envelope.
- **M3:** relay ↔ owner sync and conflict handling.
- **Later:** grant status lists, scoped raw queries, a relational spec with `decide_complete`.
- Unknown tenant: not representable here; each `State` has exactly one owner (adr:0002), so tenant isolation is structural.
- Never in this change: a Lean model of cryptography, JSON-LD or storage.
