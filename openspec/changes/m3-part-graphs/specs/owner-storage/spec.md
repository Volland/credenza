## ADDED Requirements

### Requirement: Every statement is in the graph of its part

Every statement the store, the ingest pipeline and the relay host write SHALL be a member of exactly one named graph of its sync part: `urn:cz:part:system` for system protocol records, grants, DID versions and relay settings; `urn:cz:part:receipt` for receipts of the relay host; the record's own graph `urn:cz:record:<cid>` for a record and its item metadata. No statement SHALL be written in the default graph. Milestone: M3.

#### Scenario: No statement without a named graph
- **WHEN** a store has run the M1 and M2 write paths (record commit, refusal receipt, grant, revocation, DID import, erasure, expiry, mailbox lease)
- **THEN** every live statement that is not a graph-membership row is a member of one named graph, and none is in the default graph

#### Scenario: Item metadata follows its record
- **WHEN** an item's `kind`, `receivedAt`, `retention` and `dataCid` statements are written for a record
- **THEN** they are members of that record's graph `urn:cz:record:<cid>`, and the export of an owner-custody record graph carries them and no other graph does

#### Scenario: Receipts are in the receipt graph
- **WHEN** the relay host writes a refusal receipt
- **THEN** its statements are members of `urn:cz:part:receipt` and of no record graph

### Requirement: Stores written before the part graphs are migrated on open

Opening a store whose layout version predates the part graphs SHALL add each legacy statement to the graph of its part in one transaction and record the new layout version, and a second open SHALL change nothing. Milestone: M3.

#### Scenario: Idempotent migration
- **WHEN** a store written by the M2 code is opened twice
- **THEN** the first open adds the memberships and the second adds none, and the set of live statements is the same before and after
