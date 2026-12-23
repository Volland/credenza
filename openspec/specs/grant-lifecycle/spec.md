# grant-lifecycle Specification

## Purpose

Defines how grant credentials are issued, presented, attenuated and revoked: each credential derives exactly one model grant, attenuation is checked when a grant is written and again at decision time, and revocation records its node time for the whole subtree in one transaction, removing read access from that time on.

## Requirements

### Requirement: Grants are CredenzaGrant credentials
A grant SHALL be a W3C VC 2.0 of type `CredenzaGrant`, context `urn:credenza:context:grants:v1` (pinned, never fetched), with `issuer` (owner VID or a delegatee), `credentialSubject.id` (grantee VID), `kind` (`delegation` or `relay`), optional `parent` (grant id) and a closed `scope` {`protocol`, `protocolPath`, `actions`, `filter`, `validFrom`, `validUntil`, `conditions`, `mayDelegate`, `history`}, with one composite proof. Its id SHALL be the sha2-256 multihash of its JCS form. Milestone: M1.

#### Scenario: Well-formed grant
- **WHEN** the owner issues a grant to `did:peer:2.agentA` for protocol `P` path `["notes"]` with actions `["read","create"]`, `validFrom` 2027-01-01T00:00:00Z and `mayDelegate` 1
- **THEN** the credential carries `type: ["VerifiableCredential","CredenzaGrant"]`, the listed scope, a single composite proof, and an id equal to the multihash of its JCS bytes

#### Scenario: Unknown scope field
- **WHEN** a grant's `scope` contains a field `admin: true`
- **THEN** ingest refuses it at stage `admission` with rule `grant-malformed`, naming the field

#### Scenario: Classical-only proof
- **WHEN** a grant carries only an `eddsa-rdfc-2022` proof
- **THEN** ingest refuses it with rule `grant-malformed` and the error `ProofTooWeak`, because Credenza-made signatures are composite (see `[[openspec:hybrid-signatures#Both halves must verify]]`)

### Requirement: Grants are stored under credenza:grants
Every accepted grant SHALL be stored as a record under the built-in protocol `credenza:grants` in the owner file of its chain's root owner, at path `grant`, with the credential as original bytes and its scope projected into the record's named graph. Only the owner and a holder of a grant with `mayDelegate` > 0 for that scope SHALL be able to write there. Milestone: M1.

#### Scenario: Owner issues a grant
- **WHEN** the owner writes a new grant through the core
- **THEN** a record under `credenza:grants` path `grant` exists, its projection holds the grantee, kind, scope and parent, and `State.grants` used by `decide` contains it

#### Scenario: Grantee without delegation tries to issue
- **WHEN** agent A holds a grant with `mayDelegate` 0 and sends a new grant naming agent B
- **THEN** the message is refused at stage `admission` with rule `no-authority` and no grant record is created

#### Scenario: Same grant twice
- **WHEN** the same grant credential is written twice
- **THEN** the second write is idempotent: one record, one grant in `State.grants`

### Requirement: Grant ingest yields the model grant
Ingest SHALL map each stored grant to exactly one M0 `Grant` value: `id`, `kind`, `issuer`, `grantee`, `scope` (window in node-time milliseconds since the Unix epoch, UTC; absent `conditions` as `always`, absent `filter` as `any`, `mayDelegate` as `depth`) and `parent`; `proofOk` SHALL be true exactly when the composite proof verifies under the issuer's key resolved per identity-resolution. Milestone: M1.

#### Scenario: Round trip to the model
- **WHEN** a stored grant is converted to the M0 `Grant` and encoded in the oracle case format
- **THEN** the JSON equals the grant field case built from the credential by the reference mapping table in the design, and `cz-oracle` kind `decide` accepts it

#### Scenario: Bad issuer proof
- **WHEN** a delegatee's grant has a composite proof whose ML-DSA-65 half fails
- **THEN** the grant is stored with `proofOk = false`, and any chain through it fails `ChainValid` (see `[[openspec:authorization-model#Admission carries a sound witness]]`)

#### Scenario: Missing validUntil
- **WHEN** a grant has no `validUntil`
- **THEN** its model window is `{start := validFrom, stop := none}`

### Requirement: Attenuation is checked when a grant is written
When a grant with a `parent` is written, the core SHALL check, before commit, that its issuer is the parent's grantee, that its scope is `within` the parent's, and that its chain depth is at most the policy's `maxDepth`. A failure SHALL refuse the write with stage `admission` and rule `grant-issuer-mismatch`, `grant-not-attenuated` or `grant-depth-exceeded`. Milestone: M1.

#### Scenario: Widened actions
- **WHEN** a parent grants `["read"]` and the child grants `["read","delete"]`
- **THEN** the child is refused with rule `grant-not-attenuated`, naming `actions`

#### Scenario: Dropped condition
- **WHEN** the parent's conditions are `and(senderIn [A], fact "kyc" sender)` and the child's are `senderIn [A]`
- **THEN** the child is refused with rule `grant-not-attenuated`, naming `conditions`

#### Scenario: Depth over the policy limit
- **WHEN** `maxDepth` is 2 and a third-level sub-grant is written
- **THEN** it is refused with rule `grant-depth-exceeded`

#### Scenario: Same checks as the model
- **WHEN** the write-time check and M0 `ChainValid` are run on the oracle `decide` corpus chains
- **THEN** every chain the write-time check accepts is one `ChainValid` accepts at a node time inside all windows (`[[openspec:authorization-model#Grant chains attenuate]]`)

### Requirement: Messages reference grants by hash
A message acting under a grant SHALL name the leaf grant id in its `grant` field; the core SHALL resolve the chain only from stored grants and from a chain presented inline with the same message. A grant id that resolves to nothing SHALL lead to the M0 refusal `(admission, no-authority)`. Milestone: M1.

#### Scenario: Known grant
- **WHEN** an agent writes with `grant` set to the id of its stored grant
- **THEN** `decide` sees the stored chain and admits with witness `grantChain`

#### Scenario: Unknown grant id
- **WHEN** a message names a grant id that is neither stored nor presented
- **THEN** it is refused at stage `admission` with rule `no-authority`

### Requirement: First contact presents the chain inline
A sender whose grant chain is not yet stored in the owner file SHALL attach a VP, held and signed with a composite proof by the message author, containing every grant of the chain. The core SHALL verify the VP, ingest each grant as a `credenza:grants` record before `decide`, and reuse stored grants afterwards. An invalid VP SHALL be refused with stage `admission` and rule `grant-presentation-invalid`. Milestone: M1.

#### Scenario: First write with a delegated chain
- **WHEN** agent B, holding owner→A→B grants not yet stored, writes with an inline VP of both
- **THEN** both grants are stored, then `decide` admits with witness `grantChain [g1, g2]`

#### Scenario: Second write without a VP
- **WHEN** agent B writes again with the same `grant` id and no VP
- **THEN** the stored chain is used and the write is admitted

#### Scenario: VP signed by someone else
- **WHEN** the inline VP's holder is not the message author
- **THEN** the message is refused with rule `grant-presentation-invalid` and no grant from the VP is stored

### Requirement: Revocation is a recorded retraction
The owner SHALL be able to revoke any grant, and an issuer any grant it issued, by writing a revocation record under `credenza:grants` path `revocation`. The core SHALL retract the grant record and record `(id, tr)` with `tr` the node time of that transaction, with a `revokedBy` statement naming the revoking VID, and SHALL revoke every descendant grant in the same transaction with the same `tr`. Revocation SHALL be permanent. Milestone: M1.

#### Scenario: Cascade in one transaction
- **WHEN** the owner revokes `g1` whose sub-grants are `g2` and `g2`'s child `g3`
- **THEN** one transaction at node time `tr` records `(g1,tr)`, `(g2,tr)` and `(g3,tr)` in `State.revoked`, matching `[[openspec:authorization-model#Revocation cascades]]`

#### Scenario: Stranger tries to revoke
- **WHEN** a party that is neither the owner nor an issuer in the chain writes a revocation for `g1`
- **THEN** it is refused at stage `admission` with rule `no-authority`

#### Scenario: Reissue after revocation
- **WHEN** a revoked grant's credential is written again
- **THEN** the write is idempotent with the revoked record, and the grant stays revoked; a new grant needs a new id

#### Scenario: Issuer revokes its sub-grant
- **WHEN** agent A, holding `g1` with `mayDelegate` 1, revokes the sub-grant `g2` it issued to B
- **THEN** `g2` is retracted and carries `revokedBy` A, so a provenance query on the owner store names A as the revoker

### Requirement: Writes under a revoked grant are kept and flagged
Records admitted under a grant before its revocation SHALL never be retracted because of it; the core SHALL add to each the layer `grantRevokedAt` with the revocation node time, in the revoking transaction, so that queries can show it. Milestone: M1.

#### Scenario: Earlier write survives
- **WHEN** agent A wrote record `r` at node time 10 under `g1` and `g1` is revoked at node time 20
- **THEN** `r` is still current, and its layers show `admittedUnder g1` and `grantRevokedAt 20`

#### Scenario: Later write refused
- **WHEN** agent A writes under `g1` at node time 21
- **THEN** it is refused at stage `admission` with rule `no-authority`

### Requirement: Revocation removes read access immediately
From the revocation's node time on, a revoked grant SHALL authorize no read, query or subscription: every request evaluated at node time `t ≥ tr` SHALL use `visible` with that `t`, and open subscriptions under the grant SHALL end with reason `grant-revoked` in the revoking transaction's commit. Milestone: M1.

#### Scenario: Read after revocation
- **WHEN** a grantee reads record `r` at node time `tr`
- **THEN** the read returns no record and the same not-found answer as for a record that does not exist

#### Scenario: Open subscription
- **WHEN** a grantee has an open subscription under `g1` and `g1` is revoked
- **THEN** the subscription ends with reason `grant-revoked` and no event committed after `tr` is delivered under it

### Requirement: Node delegation is a grant
The relay's authority over an owner's data SHALL be a `delegation` grant from the owner to the node VID listing the `custody: node` protocols and the actions `read` and `process`. The relay SHALL project nothing for an owner without a valid node delegation at the message's node time, and revoking it SHALL stop relay processing from that node time on. Milestone: M1.

#### Scenario: Onboarding
- **WHEN** an owner onboards to a relay
- **THEN** the owner issues a delegation grant to the node VID for its `custody: node` protocols, stored in both the owner file and the relay's copy of it

#### Scenario: Delegation revoked
- **WHEN** the owner revokes the node delegation at node time 50
- **THEN** a `custody: node` message received at node time 51 gets `receiptOnly` and is not projected

### Requirement: Relay grants are issued by authors
A `relay` grant SHALL be issued by a message author to the sender that relays for it, with no `parent`, `mayDelegate` 0 and actions exactly `["process"]`; it SHALL be presented inline like a chain and stored under `credenza:grants`. It SHALL satisfy only author binding (`RelayOk`) and SHALL never be a witness for a write or read. Milestone: M1.

#### Scenario: Relayed author
- **WHEN** gateway G sends a message authored by Alice, presenting Alice's relay grant to G
- **THEN** author binding passes and admission still needs Alice's own authority (`[[openspec:authorization-model#Relay grants are single-link]]`)

#### Scenario: Relay grant with extra actions
- **WHEN** a relay grant lists `["process","create"]`
- **THEN** it is refused with rule `grant-malformed`

#### Scenario: Relay grant as read authority
- **WHEN** G reads a record naming its relay grant as `grant`
- **THEN** the read returns not-found, as for no grant

### Requirement: Grant requests need owner approval
A party SHALL be able to request a grant by sending a `request` record under `credenza:grants` with a proposed scope; the request SHALL confer no authority. The owner SHALL answer by issuing a grant (equal to or narrower than the proposal) as a child record, or a `decline` child; requests from agents SHALL need human confirmation on the owner side. An unanswered request SHALL time out after its TTL in node time. Milestone: M1.

#### Scenario: Approved narrower
- **WHEN** agent A requests read+create on `notes` and the owner approves read only
- **THEN** a grant with actions `["read"]` is issued as the request's child, and A's write under it is refused with `no-authority`

#### Scenario: Timeout
- **WHEN** a request with TTL 86400 s is not answered within 86400 s of node time
- **THEN** a `timedOut` receipt is written and no grant exists

#### Scenario: Request is not authority
- **WHEN** A writes under the id of its pending request
- **THEN** the write is refused with `no-authority`

### Requirement: Grant use is traceable
Every record admitted under a grant chain SHALL carry the layer `admittedUnder` with the chain ids, and the core SHALL answer, for a grant id, the records admitted under it and under its descendants, ordered by node time. Milestone: M1.

#### Scenario: What did my agent do
- **WHEN** the owner asks for activity under grant `g1`, with a sub-grant `g2` used by agent B
- **THEN** the answer lists every record admitted under `g1` or `g2`, with author, protocol, path and node time

### Requirement: Relay grants are admitted as evidence
A relay grant presented inline SHALL be in a VP signed by the TSP sender as holder. Ingest SHALL store it under `credenza:grants` as `kind: relay` evidence when its proof verifies against its issuer (the message author) and its subject equals the VP holder and the sender; this admission is exempt from the delegation write rule, because a relay grant authorizes nothing by itself. Milestone: M1.

#### Scenario: Gateway presents Alice's relay grant
- **WHEN** gateway G's first message for Alice carries a VP signed by G holding Alice's relay grant to G
- **THEN** the grant is stored as `kind: relay` evidence and author binding for Alice's message passes

#### Scenario: Holder is not the sender
- **WHEN** the VP holding a relay grant is signed by a party other than the TSP sender
- **THEN** the grant is not stored and the message is refused at stage `admission` with rule `relay-holder-mismatch`

### Requirement: Unresolvable issuers are refused
A grant whose issuer has no verification method in the owner store at node time SHALL be refused at stage `admission` with rule `issuer-unresolvable` and a refusal receipt. Like every refusal it SHALL be re-evaluated on redelivery, so a grant re-presented after the owner imports the issuer's DID document (record-ingest) can be admitted. Milestone: M1.

#### Scenario: Unknown issuer in M1
- **WHEN** a chain includes a sub-grant issued by `did:webvh:example.org:carol` whose log the owner never imported
- **THEN** it is refused with rule `issuer-unresolvable` and a receipt is written

#### Scenario: Re-presented after import
- **WHEN** the owner imports Carol's log and the same chain is presented again
- **THEN** the sub-grant's proof is checked against Carol's key and the chain is admitted if it verifies
