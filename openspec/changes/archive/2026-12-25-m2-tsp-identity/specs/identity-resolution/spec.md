## ADDED Requirements

### Requirement: DID methods follow the role
Credenza SHALL accept `did:webvh` for owner VIDs, `did:web` or `did:webvh` on the relay's configured domain for node VIDs, and `did:peer:2` for agent and pairwise VIDs; a VID of any other method, or of an allowed method in the wrong role, SHALL fail with `UnsupportedDidMethod { method, role }`, and a node VID on another domain with `NodeVidOffDomain { domain }`. Milestone: M2.

#### Scenario: Owner on did:key
- **WHEN** onboarding is attempted with owner VID `did:key:z6Mk…`
- **THEN** it fails with `UnsupportedDidMethod { method: "key", role: "owner" }`

#### Scenario: Agent on did:peer:2
- **WHEN** an agent VID `did:peer:2.Vz….Ez…` is used as a TSP sender
- **THEN** it resolves locally without any network request

#### Scenario: Node VID on another domain
- **WHEN** a relay configured for `relay.example` is given the node VID `did:web:other.example`
- **THEN** it fails with `NodeVidOffDomain { domain: "other.example" }`

### Requirement: Resolution is the only HTTPS exchange
DID resolution SHALL be the only exchange outside TSP: the resolver SHALL issue only HTTPS GET requests for `did.jsonl` (did:webvh) or `did.json` (did:web) and their witness files, with TLS certificate validation, no cookies or credentials, and no owner data in the URL, headers or body. Only the TSP transport and the push sender (opaque wake tokens, adr:0020) SHALL open other network connections. Milestone: M2.

#### Scenario: Request shape
- **WHEN** the resolver fetches `did:webvh:{scid}:example.com:alice`
- **THEN** exactly one GET to `https://example.com/alice/did.jsonl` is made, with no request body and no `Authorization` or `Cookie` header

#### Scenario: Plain HTTP
- **WHEN** a `did:web` document redirects to an `http://` URL
- **THEN** resolution fails with `ResolutionFailed { reason: "insecure-transport" }`

#### Scenario: Dependency check
- **WHEN** the workspace dependency check runs
- **THEN** only the resolver and transport crates may depend on an HTTP client crate (`[[openspec:language-bindings#No transport in bindings]]`)

### Requirement: Messages verify against the key valid at receipt
Author signatures on TSP messages and signed bundles SHALL be verified against the verification method valid, per the stored DID versions, at the node time of receipt; the result SHALL be stored as a layer with that node time. A key removed from the document before that node time SHALL fail with `KeyNotValidAtTime`, and stored results SHALL never change when keys rotate later. Milestone: M2.

#### Scenario: Earlier signature survives rotation
- **WHEN** a message signed with key K1 was verified at node time 10 and the author rotates to K2 at valid time 20
- **THEN** the stored record keeps `signatureVerifiedAt 10` and remains admitted

#### Scenario: Later signature with the old key
- **WHEN** a message signed with K1 arrives at node time 30, after K1 was removed at 20
- **THEN** verification fails with `KeyNotValidAtTime` and the message is refused at stage `admission` with rule `author-signature`

#### Scenario: Backdated message
- **WHEN** that message claims `dateCreated` 15
- **THEN** the claim is ignored and verification still uses node time 30

### Requirement: Credential proofs verify against the key valid at creation
A grant's or third-party credential's issuer proof SHALL be verified against the issuer's key valid, in the issuer's verified DID history, at the proof's `created` time, which SHALL be no later than the node time of receipt; the record SHALL carry the layer `issuerKeyValidAt` and the predicate `issuer-key-rotated` SHALL hold when that key is no longer current at receipt. Milestone: M2.

#### Scenario: Diploma signed before rotation
- **WHEN** a credential's proof `created` is 2025-05-01 and the issuer rotated keys on 2026-01-01
- **THEN** the proof verifies with the 2025 key, and `issuer-key-rotated` holds for policy to use

#### Scenario: Sub-grant presented after its issuer rotated
- **WHEN** agent A signs a sub-grant with key K1 at `created` 10, rotates to K2 at 20, and the sub-grant is first presented at node time 30
- **THEN** its proof verifies against K1, valid at 10 in A's verified history, and the chain is judged as usual

#### Scenario: Future-dated proof
- **WHEN** the proof's `created` is later than the node time of receipt
- **THEN** verification fails with `ProofCreatedInFuture`

### Requirement: Verification methods are hybrid
Credenza-created DID documents SHALL list a composite Ed25519+ML-DSA-65 multikey under `authentication` and `assertionMethod` and an X-Wing multikey under `keyAgreement`. A counterparty lacking either key SHALL be unable to form a TSP relationship (`NoHybridKeys`), but its classical credential proofs SHALL still verify as `classical`. Suites and codes pinned earlier SHALL stay verifiable; new keys SHALL use the current pins (adr:0016). Milestone: M2.

#### Scenario: New owner document
- **WHEN** an owner DID is created
- **THEN** its document has exactly one composite authentication key and one X-Wing `keyAgreement` key, both multibase base58btc multikeys with the pinned codes (`[[openspec:hybrid-signatures#Frozen vectors use pinned codes]]`)

#### Scenario: Classical-only peer
- **WHEN** a party whose document has only an Ed25519 key requests a relationship
- **THEN** the request fails with `NoHybridKeys`

#### Scenario: Retired draft suite
- **WHEN** a credential proved under an ML-DSA suite id pinned by an earlier release, and since replaced, is ingested
- **THEN** its proof verifies as before, and a key created now uses only the current suite id

### Requirement: Routes are published in the owner document
The owner's DID document SHALL publish a service entry of the Credenza-defined type `CredenzaTSPRoute` whose route lists the relay's node VID as the intermediary for nested and routed messages; senders SHALL route to the owner through it, and the relay SHALL accept routed traffic for an owner only while the owner's current document names its node VID. Milestone: M2.

#### Scenario: Route after onboarding
- **WHEN** an owner onboards to relay `did:web:relay.example`
- **THEN** a new DID version adds a `CredenzaTSPRoute` service whose route is `["did:web:relay.example"]`

#### Scenario: Owner moves away
- **WHEN** a later DID version drops the relay from the route
- **THEN** after the relay re-resolves the document, it refuses new routed messages for that owner at stage `envelope` with rule `route-not-current`

### Requirement: Resolution results expire by node time
A cached resolution SHALL be reused for at most its TTL in node time (default 300000 ms, configurable per deployment) and re-resolved afterwards; a message whose sender cannot be resolved SHALL be refused at stage `envelope` with rule `sender-unresolvable`. Milestone: M2.

#### Scenario: Within TTL
- **WHEN** the same sender sends two messages 1000 ms of node time apart
- **THEN** only one resolution request is made

#### Scenario: Host down after TTL
- **WHEN** the TTL has passed and the DID host times out
- **THEN** the stored versions are used if the last successful resolution is younger than the stale limit (default 86400000 ms); otherwise the message is refused with `sender-unresolvable`

### Requirement: Resolution failures are typed and bounded
Resolution SHALL fail with one of `NotFound`, `ResolutionFailed { reason }`, `LogInvalid`, `LogForked`, `UnsupportedDidMethod`, `DocumentTooLarge` or `Timeout`; a document or log larger than 1 MiB or with more than 10000 entries SHALL fail with `DocumentTooLarge`, and one fetch SHALL time out after 10 s. Milestone: M2.

#### Scenario: Huge log
- **WHEN** a host serves a 50 MiB `did.jsonl`
- **THEN** the fetch stops after 1 MiB and fails with `DocumentTooLarge`

#### Scenario: Slow host
- **WHEN** the host sends one byte per second
- **THEN** the fetch fails with `Timeout` after 10 s

### Requirement: Pairwise identifiers come from the handshake
`did:peer:2` identifiers for agents and pairwise relationships SHALL be generated by the core with fresh composite and X-Wing keys whose private parts stay in the keystore, SHALL be resolved without network, and SHALL be stored under `credenza:dids` when first used. Milestone: M2.

#### Scenario: New pairwise VID
- **WHEN** the owner forms a pairwise relationship with a counterparty
- **THEN** a new `did:peer:2` is generated with a composite key and an X-Wing key, and no private key byte leaves the core (`[[openspec:language-bindings#Secret key bytes never cross the boundary]]`)
