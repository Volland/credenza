## Context

`m3-sync` partitions statements by part and exports with the graph filter of `m0-tiramemsu-contract`
(graphs and predicates are ANDed; a graph filter drops the default graph). M1 and M2 write most
statements with no graph, and the item predicates are shared by records and receipts, so a predicate
filter cannot keep owner-custody facts off the relay.

## Decisions

### D1: One helper at the write chokepoints

`cz-store` gains `PartGraph` (`System`, `Receipt`, `Record(cid)`, `Item(cid)`) and `Tx` extension
`assert_in(part, s, p, o, valid)` that asserts and adds the membership in the same transaction.
The existing `tx.assert` call sites in `cz-store`, `cz-ingest` and `credenza-relay` move to it; the
raw `assert` stays only for graph-membership rows. Rejected: a post-commit classifier, because a
crash between the commit and the classification leaves statements in no graph.

### D2: Item metadata has its own graph

Projecting an update or delete retracts every member of the record's data graph
(`cz-ingest::project::retract_graph`). Item metadata in that graph would be retracted with it, which
breaks "structure is never deleted". Item metadata therefore goes to `urn:cz:item:<cid>` (receipts:
`urn:cz:part:receipt`), and an export picks the data graph and the item graph of a record together.

### D2b: Custody is not in the graph name

Node or owner custody is a property of the record's protocol type and is read when the export picks
the record graphs. A graph name does not carry it, so a protocol type change needs no rewrite.

### D3: Explicit migration

The layout version rises to 2. An open of layout 1 is refused (the existing rule: a lower layout opens only through an explicit, logged migration), and `cz_store::migrate` adds each legacy statement to its part graph, using
the statement's predicate and subject kind, in one transaction, records layout 2 and a `migratedFrom` statement. It is idempotent.

### D4: The erasure log is statements in `urn:cz:part:system`

`m3-sync` D3 is carried by the graph, so `credenza/sync/changeset/v1` needs no erasures field.

## Risks

- About 94 write sites change; a missed one shows in the guard test (no statement in the default
  graph), which runs over every M1 and M2 write path.
- Statement counts in existing tests change by the membership rows; the test helpers already
  exclude `sys:inGraph` rows.
