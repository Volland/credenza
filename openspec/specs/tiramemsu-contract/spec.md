# tiramemsu-contract Specification

## Purpose

Defines the behaviour Credenza relies on from tiramemsu at its pinned commit — filtered change export for partial replication and the algorithm-agile signed-bundle envelope for composite signatures — and Credenza's own acceptance rule for bundles, checked by integration tests in this repository (adr:0010, adr:0016).

Times follow tiramemsu: a change set covers the source's local transaction range `(since_t, last_t]`; the receiver records merged statements at its own local transaction time and links each to its origin transaction with `tm:mergedFrom`; valid time travels with each statement unchanged.

## Requirements

### Requirement: Pinned tiramemsu commit
Credenza SHALL depend on tiramemsu by an exact git revision recorded in the workspace `Cargo.toml`, and that revision SHALL contain the archived changes `add-filtered-export` and `add-signed-bundle-v2`.

#### Scenario: Revision without the prerequisites
- **WHEN** the pinned revision lacks either archived change
- **THEN** the contract tests fail to compile or fail with a message naming the missing change

### Requirement: Filtered export is exact
`export_changes` restricted to a set of named graphs, from a cursor `since_t` (a local transaction number of the source file), SHALL return the range `(since_t, last_t]` and exactly the statements and retractions of that range that belong to graphs in the set — none of any other graph and none of the default graph — and SHALL exclude, whole and reported, any closure that contains a statement outside the set.

#### Scenario: Owner-custody graph excluded
- **WHEN** a file holds graphs G1 (node custody) and G2 (owner custody) and changes are exported for `{G1}`
- **THEN** the export contains every change of G1 in the range and no statement of G2 or of the default graph

#### Scenario: Closure spanning two graphs
- **WHEN** a closure contains a statement of G1 and a statement of G2 and changes are exported for `{G1}`
- **THEN** the whole closure is excluded, the export reports its id, and no statement of G2 is in the export

#### Scenario: Incremental cursor
- **WHEN** changes for `{G1}` are exported with `since_t = 50` and G1 changed in transactions 51 and 53 while G2 changed in 52
- **THEN** the export covers `(50, 53]` and contains exactly the G1 events of transactions 51 and 53

### Requirement: Filtered merge reproduces the partition
Merging a filtered export into a fresh peer SHALL reproduce exactly the exported graphs as the set of (canonical id, content, valid time, retracted, retraction kind), SHALL link every merged statement to its origin transaction with `tm:mergedFrom`, SHALL record the merged statements at the receiver's own local transaction time, and SHALL advance the receiver's cursor for the source to `last_t` only when the merge commits.

#### Scenario: Round trip
- **WHEN** a filtered export of `{G1}` is merged into an empty peer
- **THEN** the peer's set of (canonical id, content, valid time, retracted, retraction kind) for G1 equals the source's, and a valid-time as-of read of G1 at any time gives the same statements on both

#### Scenario: Origin transaction kept
- **WHEN** a merged statement originated in the source's transaction 41
- **THEN** the peer relates it by `tm:mergedFrom` to that origin transaction, and its own transaction time for the statement is the merge transaction

#### Scenario: Failed merge keeps the cursor
- **WHEN** a merge of a filtered export fails a commit-time check
- **THEN** nothing is written and the receiver's cursor for the source is unchanged

### Requirement: Composite signed bundles
A `tiramemsu-signed-bundle/2` envelope with `alg` equal to `Ed25519+ML-DSA-65` SHALL verify only when both halves verify, and a `tiramemsu-signed-bundle/1` envelope SHALL still verify unchanged at the tiramemsu level.

#### Scenario: v2 with one bad half
- **WHEN** the ML-DSA-65 half of a v2 envelope signature is corrupted
- **THEN** verification fails with `SignatureInvalid`

#### Scenario: v1 still verifiable
- **WHEN** a v1 Ed25519 envelope from the tiramemsu test corpus is verified at the pinned revision
- **THEN** it verifies with the same key id as before

### Requirement: Bundle signatures are never downgraded
Credenza SHALL produce only `tiramemsu-signed-bundle/2` envelopes with `alg` `Ed25519+ML-DSA-65`, and SHALL reject with `ProofTooWeak` any `/1` envelope, and any `/2` envelope with a single-algorithm `alg`, from a signer whose key Credenza holds as composite.

#### Scenario: Classical envelope from a composite signer
- **WHEN** Credenza receives a valid `/1` Ed25519 envelope signed by the Ed25519 half of a peer whose composite key it holds
- **THEN** acceptance fails with `ProofTooWeak`

#### Scenario: Credenza's own bundles
- **WHEN** Credenza signs a change set
- **THEN** the envelope is `tiramemsu-signed-bundle/2` with `alg` `Ed25519+ML-DSA-65`
