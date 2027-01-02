# Proposal

## Why

ADR 0010 makes the relay a partial peer of the owner's file, synced by signed, filtered change sets; ADR 0016 requires every signature Credenza makes, including signed bundles, to be composite. tiramemsu syncs whole files and signs bundles with Ed25519 only. Two prerequisite changes in tiramemsu close the gap; this change pins the tiramemsu revision that contains them and proves, from this repository, that the behaviour Credenza relies on is there. Without it, an owner-custody graph could leak into a relay export, or a classical-only bundle could be accepted from a peer whose key is composite, which defeats the post-quantum choice for a store that never forgets.

## What Changes

- **Pinned tiramemsu.** A git dependency by exact revision containing the archived changes `add-filtered-export` and `add-signed-bundle-v2`.
- **Contract tests** (`cz-tiramemsu-contract`, test-only): filtered export exactness (including closures spanning graphs and incremental cursors), filtered merge reproduction on both time axes, composite `/2` bundles, `/1` compatibility.
- **Credenza's bundle acceptance rule**: produce only composite `/2`; refuse downgraded envelopes from composite signers.

## M0 sequence

Last of five M0 changes: `m0-toolchain` → `m0-authz-model` → `m0-hybrid-crypto` / `m0-pinned-jsonld` → **`m0-tiramemsu-contract`**. Depends on `m0-toolchain`, on `m0-hybrid-crypto` (composite signatures) and on prerequisites P1 and P2. It is the only M0 change blocked by tiramemsu.

## Trust assumption

The relay holds node-custody graphs in plaintext and must never receive owner-custody graphs (adr:0003). Filtered export is the mechanism that enforces this on sync; its exactness requirement is therefore a confidentiality requirement, and a closure that spans custody boundaries is excluded rather than split or included.

## Capabilities

### New Capabilities

- `tiramemsu-contract`: the tiramemsu behaviour Credenza depends on, checked against the pinned commit, plus Credenza's bundle acceptance rule. Ordinary capability: behaviour of an external engine checked by integration tests; its acceptance rule reuses the strength order proven in `hybrid-signatures`.

### Modified Capabilities

None.

## Impact

**ADRs realized:** adr:0010 (its tiramemsu prerequisite), adr:0016 (signed bundles).

**Docs (tg.md):**
- `[[decisions#Partial replication]]`, `[[decisions#Node VID and custody]]`, `[[decisions#Hybrid post-quantum crypto]]`.
- New `tiramemsu-contract` section in `tg.md/architecture.md`.

**Binding constraints:**
- `[[constraints#Peer sync is file-wide]]` (the limit P1 lifts)
- `[[constraints#Tiramemsu never forgets]]`
- `[[constraints#Tiramemsu single writer]]`
- `[[constraints#Post-quantum primitives]]`

**Requirements added:**
- `[[openspec:tiramemsu-contract#Pinned tiramemsu commit]]`, `[[openspec:tiramemsu-contract#Filtered export is exact]]`, `[[openspec:tiramemsu-contract#Filtered merge reproduces the partition]]`, `[[openspec:tiramemsu-contract#Composite signed bundles]]`, `[[openspec:tiramemsu-contract#Bundle signatures are never downgraded]]`

**Code:** new `crates/cz-tiramemsu-contract` (`publish = false`); a bundle-acceptance function in `cz-crypto` or a thin `cz-sync` module (decided in design).

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P1 | tiramemsu `add-filtered-export`: `export_changes` restricted to a set of named graphs, excluding the default graph, excluding and reporting closures that span the set, on SQLite and redb | tiramemsu maintainer (Volodymyr Pavlyshyn) | change archived in `../tiramemsu/openspec/changes/archive/`, commit pinned in `Cargo.toml` | landed: `add-filtered-export` (`e0efddc`) and its follow-up `fix-filtered-export-membership`, found by the contract suite; pinned at `61f78207e26afb9b6a7cc43c14038513100a10a5` |
| P2 | tiramemsu `add-signed-bundle-v2`: `tiramemsu-signed-bundle/2` with an `alg` registry including `Ed25519+ML-DSA-65`, verifying `/1` unchanged | tiramemsu maintainer | archived change, same pin as P1 | landed: `add-signed-bundle-v2` (archived in `../tiramemsu`); pinned at `61f78207e26afb9b6a7cc43c14038513100a10a5` |

P1 and P2 are additive in tiramemsu and do not change existing behaviour.

**Rollback:** revert the change; the tiramemsu prerequisites stay, being additive.

## Non-goals

- Relay ↔ owner sync over TSP, conflict handling and "owner wins": M3.
- Bundle signing keys' custody and rotation: M2 (node VID) and M3.
- Changing tiramemsu's merge semantics: the contract records them as they are (receiver transaction time, `tm:mergedFrom`).
