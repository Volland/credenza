## Why

`m3-sync` exports and imports by graph (`ExportFilter.graphs` of `m0-tiramemsu-contract`), and a
graph-filtered export drops the default graph. Today only record data lives in a named graph
(`urn:cz:record:<cid>`); item metadata, receipts, grants, DID versions and relay system statements
are written with no graph. A filtered export therefore cannot carry them, and a predicate filter
cannot replace the graph because `kind`, `receivedAt`, `retention` and the other item predicates are
written for records and receipts alike, so it could not keep owner-custody facts off the relay.

## What Changes

- Every statement `cz-store`, `cz-ingest` and `credenza-relay` write joins the named graph of its
  sync part: `urn:cz:part:system`, `urn:cz:part:receipt`, and for a record's item metadata the
  record's own graph `urn:cz:record:<cid>`. Record custody (node or owner) stays a property of the
  record's protocol type, read when the export chooses the record graphs.
- One helper in `cz-store` (`Store::part_graph`, `PartGraph`) adds the membership; the write sites
  call it through the existing transaction wrappers instead of each choosing a graph.
- A test fails when a write site leaves a statement in no named graph.
- The erasure log travels as statements in `urn:cz:part:system` (`m3-sync` D3), so
  `credenza/sync/changeset/v1` keeps no separate erasures field.

## Impact

- Capabilities: `owner-storage` (ADDED: the part-graph requirements).
- Code: `cz-store` (graph, store, vocab), `cz-ingest` (did, grants, mailbox, pipeline, project,
  relationships), `credenza-relay` (system).
- Existing stores: an explicit migration adds the part-graph membership to statements written before this
  change (`cz_store::migrate`, idempotent).
- Unblocks `m3-sync` tasks 5.2, 5.3 and 5.5.
