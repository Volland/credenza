## ADDED Requirements

### Requirement: Every statement is in the graph of its part

Every statement the owner store and the ingest pipeline write SHALL be a member of exactly one named graph, and none SHALL be in the default graph. System protocol records, grants, DID versions and relationship books are in `urn:cz:part:system`, receipts in `urn:cz:part:receipt`, a record's projected data in `urn:cz:record:<cid>` and its item metadata in `urn:cz:item:<cid>`. Milestone: M3.

#### Scenario: No statement without a named graph
- **WHEN** a store has run the M1 and M2 write paths (record commit, refusal receipt, grant, revocation, DID import, erasure, expiry, mailbox lease)
- **THEN** every live statement that is not a graph-membership row is a member of one named graph, and none is in the default graph

#### Scenario: Item metadata survives an update or delete of its record
- **WHEN** a record is updated or deleted and its data graph `urn:cz:record:<cid>` is retracted
- **THEN** its item graph `urn:cz:item:<cid>` keeps every statement (structure is never deleted), and both graphs have the custody of the record's protocol type

#### Scenario: Receipts are in the receipt graph
- **WHEN** a refusal receipt is written
- **THEN** its statements are members of `urn:cz:part:receipt` and of no record graph

### Requirement: Stores written before the part graphs are migrated explicitly

A store that records layout 1 SHALL be refused by every open with `UnsupportedLayout { found: 1, supported: 2 }` and migrated only by the explicit `migrate` call, which adds each legacy statement that is in no graph to the graph of its part, records layout 2 and a `migratedFrom` log statement in one transaction. A second `migrate` SHALL change nothing. Milestone: M3.

#### Scenario: Idempotent migration
- **WHEN** a layout 1 store is opened, refused, migrated and migrated again
- **THEN** the opens write nothing, the first migration groups the legacy statements, and the second changes nothing
