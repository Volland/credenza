---
type: Decision
status: accepted
date: 2026-12-30
openspec: [owner-sync]
---
# M3 sync decisions

Decisions of the `m3-sync` change, settled on 2026-12-30 with the recommended defaults before the thirteen `owner-sync` requirements moved from `product-spec`, and open to amendment while the change is open.

## Statements are partitioned by part and checked on both ends

D1: every statement belongs to one of `system`, `nodeRecord`, `receipt` or `ownerRecord`; the relay partition is all but `ownerRecord`, the exporter filters by part, and the importer refuses the whole change set if one statement violates it.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[constraints#Peer sync is file-wide]]

<option id="filter-both-ends" outcome="chosen">

Filter on export and check again on import (`relay_import_rejects_owner_custody`), so one bug or stolen key cannot move owner-custody content to the relay.

</option>

<option id="filter-export-only" outcome="rejected">

Trust the exporter: one exporter bug would leak owner content to the relay.

</option>

## Conflicts resolve by origin, not last writer

D1: a conflict resolves to the owner's value, and `View::conflicts` lists every conflict as evidence instead of dropping it (ADR 0010).

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="owner-precedence" outcome="chosen">

Owner over node, by origin: deterministic, with no clock comparison between machines.

</option>

<option id="lww" outcome="rejected">

Last-writer-wins by timestamp: a relay with a skewed clock would win.

</option>

<option id="crdt" outcome="rejected">

Per-field CRDTs: too much machinery for one owner and one relay, and statements are not CRDT values.

</option>

## Cursors are gap-free

D1: each side keeps one inbound cursor per peer, and a change set must start at or before it (`since ≤ cursor`), so overlap is accepted because merge is idempotent and a gap is refused with `sync/cursor-gap`.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="gapless" outcome="chosen">

Refuse gaps and accept overlap; lost change sets are re-requested from the cursor.

</option>

<option id="vector-clock" outcome="rejected">

Version vectors: one peer per owner makes them unnecessary in v1.

</option>

## The node delegation is the sync gate

D1: sync runs only while the owner's node delegation is valid at the side's own node time under the M0 chain rules, and each side applies a revocation from the node time at which it recorded it.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Grants as VCs]]
- cites:: [[decisions-authz#Node time and timestamped revocation]] {intent: usesMethodIn}

## Change sets travel only over TSP

D1: a change set is the payload `credenza/sync/changeset/v1` in a direct TSP message between owner and node VID, wrapped in the composite-signed `tiramemsu-signed-bundle/2`, and a re-send request is `credenza/sync/pull/v1 {since}`.

- motivated_by:: [[decisions#TSP only]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

## Merged statements are re-checked by the receiver

D2: every statement of an imported change set passes the receiver's protocol, shape, predicate, grant and policy checks before the merge commits, and one failure refuses the whole change set with `sync/ingest-check`.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="recheck" outcome="chosen">

Re-check on merge (adr:0024): a merged change set is the one write path that bypasses ingest.

</option>

<option id="trust-peer" outcome="rejected">

Trust the signed peer: one stolen key would bypass every protocol rule.

</option>

## The erasure log is exported as system statements

D3: the owner's signed erasure requests travel in the change set to the relay and come back on restore, as a new requirement and not an extension of "Erasure propagates through sync".

- motivated_by:: [[decisions#Partial replication]] {weight: primary}

<option id="new-requirement" outcome="chosen">

A separate requirement: it moves requests, and covers owner-custody records too.

</option>

## Cursors are per peer, so a new node VID starts from 0

D4: a re-issued delegation to the same node VID continues from its cursor, and a different node VID has no cursor, so the owner exports from 0. No special rule is needed.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

## Receipts sync to the owner

D5: every receipt the relay records, stage-1 refusals of `custody: owner` traffic included, is a `receipt` statement in the relay to owner change set, so the owner has one history.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}

## Erasure does not touch receipts

D6: a shred of owner-custody content changes nothing in the relay's receipts, because receipts hold no content.

- motivated_by:: [[decisions#Partial replication]]

## Statement ids are content hashes

D7: `Stmt.sid` is the hash of (graph, op, origin, originTx), which lean-tiramemsu (P14) must model; `merge_idempotent` cannot be proven without it.

- motivated_by:: [[constraints#Peer sync is file-wide]] {weight: primary}

## The Rust partition mirrors the Lean one

Built for task 5.1: `cz-model::sync` holds the serde mirrors of the Lean sync types, and `crates/cz-sync` module `partition` ports the Lean partition functions name for name.

- motivated_by:: [[decisions-authz#Rust refinement of the model]] {weight: primary}
- cites:: [[decisions-sync#Statements are partitioned by part and checked on both ends]] {intent: usesMethodIn}

The module adds `part_of` over a `GraphKind`. The crate is pure, builds for wasm32 and is in the `ci.sh` wasm32 step. Its test reads and writes every case of the recorded `lean/oracle/cases/sync/sync.jsonl` (sides, change sets, steps, observations and results) and compares the JSON unchanged, so the types equal the Lean ones before the oracle runs them in task 5.6.

## The Rust import is a pure port of importCS

Built for task 5.3: `crates/cz-sync` module `import` ports `gateOpen`, `importCS` and `merge` name for name over the model types, and `SyncRefusal::rule` gives the Lean rule ids.

- motivated_by:: [[decisions-authz#Rust refinement of the model]] {weight: primary}
- cites:: [[decisions-sync#Merged statements are re-checked by the receiver]] {intent: usesMethodIn}

The gate calls `cz_authz::chain::{resolve, links_ok}`. A refusal returns before anything changes, and the merge is one step over statements, cursor and erasure log. The binding to a tiramemsu transaction, with the crash-mid-merge scenario, waits for `m0-tiramemsu-contract`. The recorded `sync-import` corpus agrees on refusal, added statements, cursor and last time.

## The Rust conflicts are a pure port of resolve

Built for task 5.4: `crates/cz-sync` module `conflicts` ports `resolve`, `conflicts` and `contentReadable` name for name, with the evidence of each conflict taken from the `bundle` of the two newest writes.

- motivated_by:: [[decisions-authz#Rust refinement of the model]] {weight: primary}
- cites:: [[decisions-sync#Conflicts resolve by origin, not last writer]] {intent: usesMethodIn}

The owner's newest write wins and every disagreement is listed, in the order its key is last written. `View::conflicts` over a tiramemsu file and the `tm:mergedFrom` link written in the store wait for `m0-tiramemsu-contract`; until then the `bundle` of a merged statement is its provenance. The conflicting traces of the corpus replay through the step interpreter of task 5.6.

## Sync payloads carry no actor and no signature flag

Built for task 5.5: `crates/cz-sync` module `wire` (feature `wire`) encodes and strictly decodes `credenza/sync/changeset/v1` and `credenza/sync/pull/v1` as canonical JSON.

- motivated_by:: [[decisions#TSP only]] {weight: primary}
- cites:: [[decisions-mailbox#Mailbox operations travel as typed TSP payloads]] {intent: usesMethodIn}
- cites:: [[decisions-sync#Change sets travel only over TSP]] {intent: usesMethodIn}

A change set payload holds its range and the signed bundle as text, never the model's `sigOk` flag, because the tiramemsu contract verifies the bundle. The actor is the TSP sender, so `check_sender` refuses any other VID, a second relay included, with `sync/unknown-peer`, and `handle_pull` checks the delegation gate first. Wiring through the relay host and the owner core waits for `m0-tiramemsu-contract`.

## The sync kinds are checked against the Lean model

Built for task 5.6: `cz-sync` module `run` ports the step interpreter, and `cz-oracle` runs `sync-export`, `sync-import` and `sync-trace` on generated cases, with the buckets of `kinds.toml`.

- motivated_by:: [[decisions-authz#Rust refinement of the model]] {weight: primary}
- cites:: [[decisions-mailbox#The mailbox is a verified operation log over receipts]] {intent: usesMethodIn}

The generators draw statements over four graphs, four parts and two keys, so conflicts are frequent, and traces of up to 40 steps whose deliveries are dropped, duplicated and reordered by the wire indices they pick; most end in a full exchange. The differential found one disagreement at once: the Lean `dedupKeys` keeps the last occurrence of a key, so `conflicts` lists them by last write, and the Rust port now does the same. Every recorded case of `lean/oracle/cases/sync` (41, with a model case for "Crash during merge") also replays through the Rust model. A run of `cargo test -p cz-oracle --test sync` draws `ORACLE_SYNC_CASES` (default 3,000) cases per kind.

## Every owner-store statement is in the graph of its part

Built for `m3-part-graphs` task 1.1: `cz-store` `assert_in` and `create_in` add each statement to `urn:cz:part:system`, `urn:cz:part:receipt` or the item graph `urn:cz:item:<cid>`, so a graph-filtered export reaches all of it.

- motivated_by:: [[decisions-sync#Statements are partitioned by part and checked on both ends]] {weight: primary}
- cites:: [[decisions-storage#Local entry in M1, same signed form as TSP]] {intent: usesMethodIn}

Item metadata is not in the record's data graph, because an update or delete retracts that graph and structure is never deleted. A predicate filter could not replace the graphs, since `kind` and `receivedAt` are written for records and receipts alike. The relay's own system file is not an owner store and is not grouped. Layout 2 records the change; a layout 1 store is refused until the explicit `cz_store::migrate` groups its legacy statements.

The erasure log is a hash-chained file beside the graph, so `OwnerStore::erase` also writes each signed request as `(urn:cz:erasure:<cid>, signedErasure, hex)` in `urn:cz:part:system`; that statement is how D3's log reaches the relay in a change set.

## The store-backed import merges in one transaction

Built for task 5.3 (partly): `cz_sync::store::import_change_set` checks in the Lean order, then calls tiramemsu's merge, whose transaction also moves the peer cursor.

- motivated_by:: [[decisions-sync#Statements are partitioned by part and checked on both ends]] {weight: primary}

The partition is read from the graph of each statement in the change set and the custody of its record, so a relay refuses an owner-custody graph even when the bundle is validly signed. The ingest re-check (D2) is a callback until the record checks over merged statements are written.

## Origin numbers are fixed by role

Decided with the owner for task 5.3: the owner's store takes tiramemsu origin 1 and a relay tenant store origin 2, set by `cz_sync::store::ensure_origin` on the first export or import.

- motivated_by:: [[decisions-sync#The store-backed import merges in one transaction]]

Sync is one owner to one relay store, so two numbers suffice and any store's state is reproducible. Several relays per owner would need a registry and is not part of M3.

## Blob payloads and wanted blobs are canonical wire forms

Built for `m3-sync-blobs` task 1.1: `cz-sync` module `wire` gains `credenza/sync/blob/v1` (`cid`, `ciphertext`, `key` in lower hex) and a `wantBlobs` list, sorted and without repeats, in `credenza/sync/pull/v1`.

- motivated_by:: [[decisions-sync#Sync payloads carry no actor and no signature flag]] {weight: primary}

Decoding is strict as for the other payloads: unknown keys, upper-case or odd-length hex and any non-canonical byte form are `payload-malformed`. The pull of a cursor alone is now `{"since":S,"type":...,"wantBlobs":[]}`.

## A blob travels with its key and is attached in the merge transaction

Built for `m3-sync-blobs` tasks 2.1 and 2.2: `offer_blobs` and `import_with_blobs` move a blob's ciphertext and key, and `apply_imported_erasures` destroys the relay's key when an erasure arrives.

- motivated_by:: [[decisions-sync#Blob payloads and wanted blobs are canonical wire forms]] {weight: primary}

The key never travels as a statement, because tiramemsu does not export sealed values, so the receiver writes its own `contentKey` statement in the same transaction that merges the record (`attach_content_key`); a crash leaves an unreferenced blob and no statement. A merged `erasedAt` marks a record erased before its key is gone, so `shred_merged_erasure` destroys the key and the blob whatever the merged statement says.

## The re-check verifies author signatures against the documents it holds

Built for `m3-sync-blobs` task 3.1: `cz_sync::store::recheck_records` verifies each merged record's author signature against the stored DID document or one that came as a blob.

- motivated_by:: [[decisions-sync#A blob travels with its key and is attached in the merge transaction]] {weight: primary}

Any assertion method of those documents counts, because the receiver cannot see which key was valid when the owner first admitted the record; the check proves the record verifies under a real document of its author. One failing record refuses the whole change set with `sync/ingest-check`.

## One endpoint serves both ends, the relay host and the owner core wire it

Built for task 5.5: `cz_sync::store::Endpoint` answers pulls and accepts change sets for either role; the relay runs it on a tenant file and `cz_core::sync::custody_of` classifies records for the owner.

- motivated_by:: [[decisions-sync#The store-backed import merges in one transaction]] {weight: primary}
- cites:: [[decisions-mailbox#Mailbox operations travel as typed TSP payloads]] {intent: usesMethodIn}

Change sets are signed with `tiramemsu-signed-bundle/2` composite envelopes that Credenza makes and verifies itself (`sign_bundle`, `verify_bundle`), because tiramemsu signs its own `Bundle` and not a `ChangeSet`. The gate is the node delegation: a revocation closes it for every later call.
