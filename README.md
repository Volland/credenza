<p align="center">
  <img src="docs/assets/credenza-logo.svg" alt="Credenza: an old Lviv kredens with stained-glass doors" width="300">
</p>

<h1 align="center">Credenza</h1>

<p align="center">
  <b>A personal data store and agent mailbox that speaks only TSP.</b><br>
  Verifiable credentials as records, protocols and grants that decide who may write and read,<br>
  post-quantum from day one, and an authorization core proven in Lean 4.
</p>

<p align="center">
  <a href="https://volland.github.io/credenza/"><b>Website: what Credenza is, what it keeps from DWN, why it is not a Solid Pod</b></a>
</p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-specification%20(M0)-b8892e">
  <img alt="transport" src="https://img.shields.io/badge/transport-TSP%20only-7a1f2b">
  <img alt="crypto" src="https://img.shields.io/badge/crypto-X--Wing%20%2B%20Ed25519%2FML--DSA--65-4a2a17">
  <img alt="proofs" src="https://img.shields.io/badge/proofs-Lean%204-3d6e8e">
</p>

---

In an old Lviv apartment the *kredens* is the carved sideboard where the household keeps what matters: the good porcelain, the documents, the keys. It has glass doors for what guests may see and locked doors for what they may not. **Credenza** is that cabinet for your digital life: one store per person, where credentials and messages are kept, shown through glass to those you have granted, and locked from everyone else.

## What it is

Credenza is a **TSP-native replacement for the DIF Decentralized Web Node (DWN)**:

- **One store per owner.** Each owner VID gets its own [tiramemsu](#related-projects) bitemporal graph file and blob directory. The same core runs embedded in your apps (native, wasm32, iOS, Android, Python, Node) and inside a thin multi-tenant relay.
- **Everything between parties is TSP.** The [Trust Spanning Protocol](https://trustoverip.github.io/tswg-tsp-specification/) carries every message: no REST, no gRPC, no second API to bypass the rules. Agents, apps and the MCP server are parties with their own VIDs.
- **Records plus projections.** A message becomes an immutable record (original bytes, CID, author, verification result). Its JSON-LD is expanded with pinned contexts and projected into a named graph you can query in valid time ("which credentials were valid on 1 March?").
- **Protocols, grants and policy decide.** Protocols declare structure and `$actions` (as in DWN). Grants are verifiable credentials that only ever narrow. Policy can only restrict. Every refusal is recorded with its stage and rule.
- **Custody per protocol.** `custody: node` data is processed on the relay under a delegation grant. `custody: owner` data is sealed end to end to the owner and is opaque to the relay. Owner keys never leave the owner's keystore.
- **Never forget, honestly.** Structure and provenance are never deleted. Content is erased by deleting blobs and crypto-shredding keys.
- **Post-quantum from day one.** Every signature Credenza makes is composite Ed25519 + ML-DSA-65 (both halves must verify), and every seal is X-Wing (X25519 + ML-KEM-768).
- **Proven where it matters.** The admission decision, grant attenuation and delegation, revocation, restrict-only policy, custody routing, grantee views, relationships, mailbox delivery, query non-interference and sync are specified in **Lean 4 first**. The Rust implementation is differential-tested against the Lean model.

## Architecture at a glance

```mermaid
flowchart LR
  subgraph Device["Owner device"]
    App["App (Swift / Kotlin / Python / Node)"] --> Core["credenza core<br/>(Rust, embedded)"]
    Core --- Store[("owner file<br/>tiramemsu + blobs")]
    Keys[["owner keystore"]] -. wraps keys .- Core
  end
  subgraph Relay["credenza-relay (node VID)"]
    Route["custody routing<br/>(Lean-proven route)"] --> NodeCore["core per owner file"]
    NodeCore --- NodeStore[("relay partition:<br/>node-custody graphs,<br/>receipts, system protocols")]
  end
  Agent["Agent / credenza-mcp<br/>(agent VID + grant)"]
  Peer["Other party (VID)"]

  Peer -- TSP --> Route
  Agent -- TSP --> Route
  Route -- "owner-custody: TSP nested, opaque" --> Core
  Core <-- "TSP: signed change sets (sync)" --> NodeCore
```

## Status

**v0.1.0 preview.** M0 (all but the tiramemsu contract) and M1 are built, and so is the first part of M2: TSP messaging and DID resolution. The embedded owner store, its Lean-verified authorization core and TSP messaging run natively, in wasm32 and through the Swift, Kotlin, Python and Node bindings. The relay host, relationships and mailbox come next. See [CHANGELOG.md](CHANGELOG.md) for what each release contains and its known limitations.

| Milestone | Delivers |
|---|---|
| **M0** | Build and proof toolchain, the Lean model of the authorization core, hybrid crypto, pinned JSON-LD, the tiramemsu contract, language bindings |
| **M1** | Embedded core, no network: storage and ingest, protocols, grants, policy, records API |
| **M2** | TSP and identity, relay host, relationships, mailbox |
| **M3** | Owner ↔ relay sync, named queries, `credenza-mcp` for agents |

Deferred past v1: SD-JWT, JOSE/COSE, BBS, raw queries, push forwarding, multiple relays, grant status lists, A2A cards, the DWN converter.

## Repository map

| Path | What is there |
|---|---|
| [`docs/adr/`](docs/adr) | Architecture decision records 0001–0021 (MADR). Start with [0002](docs/adr/0002-one-tiramemsu-file-per-owner-vid.md), [0003](docs/adr/0003-node-vid-and-custody-per-protocol.md), [0017](docs/adr/0017-lean-guided-specification.md) and [0020](docs/adr/0020-tsp-is-the-only-transport.md). |
| [`openspec/changes/m0-*`](openspec/changes) | The six M0 changes: proposal, design (with Lean models and theorem statements), delta specs, and tasks where every task has a **Spec**, a **Proof** and a **Verify** line. |
| [`openspec/changes/product-spec`](openspec/changes/product-spec) | The behavioural spec of Credenza v1: 13 capabilities, 175 requirements, 470 scenarios. Milestone changes carve their requirements out of it unchanged. |
| [`tg.md/`](tg.md) | The project's intent as a typed graph: decisions, constraints and glossary, linked by named edges (`motivated_by`, `constrains`, `defines`, …). |
| [`Types/`](Types), [`Templates/`](Templates) | The ontology and templates for `tg.md/`. |
| `docs/assets/` | The logo. |

Planned code layout (from the M0 specs): `crates/cz-*` (Rust core), `crates/credenza` (facade), `crates/credenza-ffi` and `crates/credenza-node` (bindings), `credenza-relay`, `credenza-mcp`, and `lean/` (libraries `Credenza` and `CredenzaProofs`, executables `cz-oracle` and `policy-check`).

## How the specification works

1. **Decide.** A choice with alternatives becomes an ADR in `docs/adr/` and a `Decision` section in `tg.md/decisions.md`.
2. **Specify.** Behaviour is written as OpenSpec requirements with WHEN/THEN scenarios. Each requirement has a stable name that code and tests cite as `[[openspec:<capability>#<Requirement>]]`.
3. **Prove the critical path.** A requirement on the critical path carries a `Machine-checked …` scenario (theorems in `CredenzaProofs`, tracked by `policy-check`) and a `Differential …` scenario (Rust and the Lean model agree on every generated and recorded case, run by `cz-oracle`).
4. **Trace.** Code is annotated with `@tg: implements::` and tests with `@tg: verifies::`, so `tg trace --gaps` shows what is unimplemented or unproven.

Useful commands, with [OpenSpec](https://github.com/Fission-AI/OpenSpec) and `tg` installed:

```bash
openspec list                                  # open changes
openspec validate product-spec --strict        # check a change
openspec show m0-authz-model                   # read a change
tg search "grant revocation"                   # find the intent behind a topic
tg cypher "MATCH (d:Decision)-[r:motivated_by]->(c) RETURN d.title, c.title"
tg check && tg ontology check                  # links and typed edges are valid
```

## Standards it builds on

- [Trust Spanning Protocol](https://trustoverip.github.io/tswg-tsp-specification/) (Trust over IP), via the OpenWallet Foundation `tsp_sdk`
- [W3C Verifiable Credentials 2.0](https://www.w3.org/TR/vc-data-model-2.0/) and [Data Integrity](https://www.w3.org/TR/vc-data-integrity/)
- [JSON-LD 1.1](https://www.w3.org/TR/json-ld11/), [RDF Dataset Canonicalization](https://www.w3.org/TR/rdf-canon/), [JCS (RFC 8785)](https://www.rfc-editor.org/rfc/rfc8785)
- [`did:webvh`](https://identity.foundation/didwebvh/), `did:web`, `did:peer:2`
- ML-DSA (FIPS 204), ML-KEM (FIPS 203), X-Wing
- [DIF Decentralized Web Node](https://identity.foundation/decentralized-web-node/spec/), whose protocol model Credenza follows and whose transport it replaces

## Related projects

- **tiramemsu**: the bitemporal graph store Credenza keeps each owner's data in (one file per owner, never forgets, crypto-shredding, peer sync).
- **lean-tiramemsu**: the Lean model of tiramemsu, shared toolchain and proof policy.

## Contributing

The project is at the specification stage, so review is the most useful contribution: read an ADR or a capability spec and open an issue where a requirement is ambiguous, untestable or in conflict with a decision. Proposed changes go through OpenSpec (`openspec/changes/<name>`), and a change that contradicts an accepted ADR must propose a superseding ADR in the same change.

## License

No license has been chosen yet. Until one is added, all rights are reserved by the authors.
