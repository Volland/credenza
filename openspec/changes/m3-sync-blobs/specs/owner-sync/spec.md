## ADDED Requirements

### Requirement: Blobs travel with the change set that references them

A change set SHALL be accompanied by every blob of the relay partition that its statements reference and the receiver lacks. Each blob SHALL travel as a `credenza/sync/blob/v1` TSP payload holding its CID, its stored ciphertext and its content key, and the receiver SHALL merge the referencing statements only after every such blob is stored. Milestone: M3.

#### Scenario: Blob before merge
- **WHEN** a change set references a blob the relay lacks
- **THEN** the relay stores the blob first and merges the statements second, and a crash between the two leaves an unreferenced blob and no statement

#### Scenario: Blob fails its CID
- **WHEN** a blob's decrypted bytes do not hash to its CID
- **THEN** the receiver refuses it with `sync/blob-cid`, stores nothing and merges nothing

### Requirement: Owner-custody blobs are never offered

The sender SHALL offer only blobs referenced by statements of the relay partition, and a relay SHALL refuse a blob payload whose CID is referenced only by owner-custody statements with `sync/owner-custody`. Milestone: M3.

#### Scenario: Owner-custody blob is not sent
- **WHEN** the owner exports to the relay while holding an owner-custody record with data
- **THEN** no blob payload carries that record's CID

### Requirement: Erasure reaches the relay's blob copy

When the erasure log of an owner reaches the relay, the relay SHALL destroy the content key it holds for the erased record, so the stored ciphertext is unreadable. Milestone: M3.

#### Scenario: Erased blob is unreadable on the relay
- **WHEN** the owner erases a node-custody record after the relay has its blob, and the next sync delivers the erasure
- **THEN** the relay's copy of the blob no longer decrypts
