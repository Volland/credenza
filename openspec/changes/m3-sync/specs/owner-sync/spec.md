## ADDED Requirements

### Requirement: Owner-custody content never reaches the relay

The owner's export to the relay SHALL contain only statements of the relay partition: system protocol records authored by the owner, `custody: node` record graphs and receipts. The relay's import SHALL refuse a change set holding any `custody: owner` record graph with refusal `sync/owner-custody`, merging nothing. Milestone: M3.

#### Scenario: Machine-checked partition safety
- **WHEN** the proofs library builds
- **THEN** theorems `export_excludes_owner_custody`, `relay_import_rejects_owner_custody` and `relay_never_holds_owner_custody` hold with axioms satisfying the proof policy: from a relay state without owner-custody statements, no sequence of imports adds one

#### Scenario: Differential partition safety
- **WHEN** the oracle runs kind `sync-export` cases over owner states mixing system, node-custody, owner-custody and receipt graphs
- **THEN** Rust `cz-sync::export_for_relay` and the Lean `Credenza.Sync.exportOwner` agree on the JCS list of exported statement ids, and none is owner-custody

#### Scenario: Forged change set with owner content
- **WHEN** a change set signed by the owner key contains a graph whose protocol type rule has `custody: owner`
- **THEN** the relay refuses it with `sync/owner-custody`, its inbound cursor is unchanged and a refusal receipt is written

### Requirement: Owner export to the relay is exact

For cursor `c`, the owner's export SHALL contain exactly the relay-partition statements with owner transaction time in `(c, last]`, using the filtered export of `[[openspec:tiramemsu-contract#Filtered export is exact]]`; closures spanning the partition boundary SHALL be excluded and reported, never split. Milestone: M3.

#### Scenario: Machine-checked exact export
- **WHEN** the proofs library builds
- **THEN** theorem `export_exact` holds with axioms satisfying the proof policy: `st ∈ (exportOwner o c).stmts ↔ st ∈ o.stmts ∧ c < st.tx ∧ st.tx ≤ o.last ∧ inRelayPartition o st`

#### Scenario: Differential exact export
- **WHEN** the oracle runs kind `sync-export` cases with cursors before, at and after the last transaction
- **THEN** Rust and the Lean model agree on the exported statement ids and on the reported spanning closures

#### Scenario: Empty range
- **WHEN** the cursor equals the owner's last transaction
- **THEN** the export is an empty change set, still signed, with `since = upto`

### Requirement: Relay exports only node records and receipts

The relay's export to the owner SHALL contain only `custody: node` record statements and receipts it recorded; the owner's import SHALL refuse a change set containing system statements or owner-custody statements of node origin with refusal `sync/forbidden-part`, merging nothing. Milestone: M3.

#### Scenario: Machine-checked relay export parts
- **WHEN** the proofs library builds
- **THEN** theorems `relay_export_parts` and `owner_rejects_node_system` hold with axioms satisfying the proof policy

#### Scenario: Differential relay export parts
- **WHEN** the oracle runs kind `sync-export` cases over relay states and kind `sync-import` cases that inject system statements of node origin
- **THEN** Rust and the Lean model agree on the export and on the import outcome

#### Scenario: Relay tries to change policy
- **WHEN** a relay change set carries a statement in the `credenza:policy` system graph
- **THEN** the owner refuses it with `sync/forbidden-part`

### Requirement: Change sets travel only between owner and node VIDs over TSP

Change sets SHALL be sent as TSP messages between the owner VID and the node VID named in the owner's node delegation grant, and nowhere else; an import whose TSP sender is not that peer VID SHALL be refused with `sync/unknown-peer`. No other transport SHALL carry change sets (adr:0020). Milestone: M3.

#### Scenario: Machine-checked peer binding
- **WHEN** the proofs library builds
- **THEN** theorem `import_requires_peer` holds with axioms satisfying the proof policy: `cs.sender ≠ side.peer → importCS side cs = .refused "sync/unknown-peer"`

#### Scenario: Differential peer binding
- **WHEN** the oracle runs kind `sync-import` cases with senders equal to the peer, to the owner itself and to a third VID
- **THEN** Rust and the Lean model agree on the outcome

#### Scenario: Second relay
- **WHEN** a change set arrives from a node VID that holds no delegation grant from the owner
- **THEN** it is refused with `sync/unknown-peer` and nothing is merged

### Requirement: Import trusts exactly the peer's key

A change set SHALL be a composite-signed bundle (`[[openspec:tiramemsu-contract#Composite signed bundles]]`); the importer SHALL accept it only if the signer is the peer VID and both signature halves verify under the peer's key valid (in valid time, from its DID log) when the bundle was signed; otherwise refusal `sync/untrusted-signer` or `sync/bundle-signature`. Milestone: M3.

#### Scenario: Machine-checked trust policy
- **WHEN** the proofs library builds
- **THEN** theorems `import_requires_peer_key` and `import_requires_valid_sig` hold with axioms satisfying the proof policy

#### Scenario: Differential trust policy
- **WHEN** the oracle runs kind `sync-import` cases with valid bundles, wrong signers, one stripped signature half and a rotated-out key
- **THEN** Rust and the Lean model agree on the outcome

#### Scenario: Downgraded bundle
- **WHEN** a bundle from the owner arrives as `tiramemsu-signed-bundle/1` or with only the Ed25519 half
- **THEN** it is refused as `[[openspec:tiramemsu-contract#Bundle signatures are never downgraded]]` requires, with refusal `sync/bundle-signature`

### Requirement: Sync cursors advance only on committed merge

Each side SHALL keep one inbound cursor per peer equal to the peer transaction time of the last committed change set; a successful import SHALL set it to the change set's `upto`, a refused or failed import SHALL leave state and cursor unchanged, and a change set with `since` greater than the cursor SHALL be refused with `sync/cursor-gap`. Milestone: M3.

#### Scenario: Machine-checked cursor discipline
- **WHEN** the proofs library builds
- **THEN** theorems `cursor_monotone`, `refused_import_unchanged` and `cursor_gap_refused` hold with axioms satisfying the proof policy

#### Scenario: Differential cursor discipline
- **WHEN** the oracle runs kind `sync-trace` cases that drop, duplicate and reorder change sets
- **THEN** Rust and the Lean model agree on both cursors after every step

#### Scenario: Crash during merge
- **WHEN** the importer crashes after merging half of a change set
- **THEN** on restart the merge is not visible and the cursor is the old one (one tiramemsu transaction), and the same change set imports successfully

### Requirement: Sync replays are idempotent

Importing a change set whose range is already covered by the cursor, fully or partly, SHALL commit only statements not yet present and SHALL leave the resolved partition unchanged; importing the same change set twice SHALL equal importing it once. Milestone: M3.

#### Scenario: Machine-checked idempotence
- **WHEN** the proofs library builds
- **THEN** theorems `merge_idempotent` and `import_idempotent` hold with axioms satisfying the proof policy

#### Scenario: Differential idempotence
- **WHEN** the oracle runs kind `sync-trace` cases where every change set is delivered two to three times
- **THEN** Rust and the Lean model agree on the final resolved partition, which equals the single-delivery result

### Requirement: Conflicts arise only on node-custody records

A conflict (the same record key written concurrently by both origins since the last exchange) SHALL be possible only for `custody: node` records; system statements, which only the owner originates, and receipts, which only their recorder originates, SHALL never conflict. Milestone: M3.

#### Scenario: Machine-checked conflict scope
- **WHEN** the proofs library builds
- **THEN** theorems `conflict_only_node_records` and `system_never_conflicts` hold with axioms satisfying the proof policy

#### Scenario: Differential conflict scope
- **WHEN** the oracle runs kind `sync-trace` cases with concurrent writes on every partition part
- **THEN** Rust `View::conflicts` and the Lean `conflicts` agree, and every reported conflict is on a node-custody record

### Requirement: Owner origin takes precedence in conflicts

For a conflicting key, both sides SHALL resolve to the owner-origin value; each conflict SHALL be listed by `View::conflicts` with both values, their origins, origin transaction times and the bundles they arrived in, and kept as history (never forgotten). Milestone: M3.

#### Scenario: Machine-checked owner precedence
- **WHEN** the proofs library builds
- **THEN** theorems `conflict_owner_wins` and `conflicts_have_evidence` hold with axioms satisfying the proof policy

#### Scenario: Differential owner precedence
- **WHEN** the oracle runs kind `sync-trace` cases with concurrent edits of node-custody records on both sides
- **THEN** Rust and the Lean model agree on the resolved value and the conflict evidence

#### Scenario: Concurrent edit of a public profile
- **WHEN** the owner sets `name = "Ada"` and the relay, under its delegation, sets `name = "A."` on the same node-custody record before the next exchange
- **THEN** after both exchanges both sides read `"Ada"` and both list one conflict with the two values and origins

### Requirement: Owner and relay converge

After the owner and the relay each import every change set the other exported, with no new writes, the resolved relay partition SHALL be equal on both sides, independent of the order, duplication and batching of change sets. Milestone: M3.

#### Scenario: Machine-checked convergence
- **WHEN** the proofs library builds
- **THEN** theorems `converge` and `resolve_order_independent` hold with axioms satisfying the proof policy: `resolve (partition o') = resolve (partition r')` after a full exchange

#### Scenario: Differential convergence
- **WHEN** the oracle runs kind `sync-trace` cases of random interleavings of local writes, exports and imports on both sides, ending with a full exchange
- **THEN** Rust and the Lean model agree on both resolved partitions, and the two are equal

### Requirement: Erasure propagates through sync

A crypto-shred of a record key or a blob deletion on either side for a relay-partition record SHALL be exported as a statement in the partition; after import the receiving side SHALL hold no readable content for that record, and replaying an older change set SHALL NOT restore it. Structure and provenance remain. Milestone: M3.

#### Scenario: Machine-checked erasure propagation
- **WHEN** the proofs library builds
- **THEN** theorems `shred_propagates` and `shred_survives_replay` hold with axioms satisfying the proof policy

#### Scenario: Differential erasure propagation
- **WHEN** the oracle runs kind `sync-trace` cases with shreds before, between and after exchanges, plus replays of pre-shred change sets
- **THEN** Rust and the Lean model agree on `contentReadable` for every record on both sides

#### Scenario: Owner erases a public post
- **WHEN** the owner erases a node-custody post at owner node time 700 and the relay imports the change set
- **THEN** the relay deletes the blob and the record key, and a later import of a change set covering `(0, 600]` leaves the post unreadable

### Requirement: Revoked node delegation stops sync

Each side SHALL refuse to export to, and import from, the peer from the node time at which it recorded revocation of the owner's node delegation grant, with refusal `sync/delegation-revoked`; change sets committed before that node time SHALL be unaffected, and nothing already merged SHALL be retracted. Milestone: M3.

#### Scenario: Machine-checked revocation gate
- **WHEN** the proofs library builds
- **THEN** theorems `revoked_delegation_refuses` and `sync_before_revocation_stable` hold with axioms satisfying the proof policy

#### Scenario: Differential revocation gate
- **WHEN** the oracle runs kind `sync-trace` cases that revoke the delegation on the owner and deliver it to the relay at varying points
- **THEN** Rust and the Lean model agree on every import and export outcome

#### Scenario: Relay pushes after revocation
- **WHEN** the owner revoked the node delegation at node time 1200 and a relay change set arrives at node time 1250
- **THEN** the owner refuses it with `sync/delegation-revoked` and writes a refusal receipt

### Requirement: Merge preserves valid time and origin

Merging a change set SHALL record each statement at the receiver's own transaction time, keep its valid time unchanged and link it to its origin with `tm:mergedFrom` (origin VID, origin transaction time, bundle hash), per `[[openspec:tiramemsu-contract#Filtered merge reproduces the partition]]`. Milestone: M3.

#### Scenario: Machine-checked provenance
- **WHEN** the proofs library builds
- **THEN** theorems `merge_preserves_valid` and `merge_records_origin` hold with axioms satisfying the proof policy

#### Scenario: Differential provenance
- **WHEN** the oracle runs kind `sync-import` cases with statements carrying valid-time intervals
- **THEN** Rust and the Lean model agree on each merged statement's valid interval and origin

### Requirement: Merged statements pass the ingest checks

Every statement of an imported change set SHALL pass the receiving side's compiled protocol rules, shapes, predicates, grant and policy checks (adr:0024) before the merge commits; one failing statement SHALL refuse the whole change set with `sync/ingest-check`, merging nothing and leaving the cursor unchanged. Milestone: M3.

#### Scenario: Machine-checked merge re-check
- **WHEN** the proofs library builds
- **THEN** theorems `merge_rechecked` and `recheck_refusal_unchanged` hold with axioms satisfying the proof policy: every merged statement satisfies `ingestOk`, and a refusal leaves state and cursor as they were

#### Scenario: Differential merge re-check
- **WHEN** the oracle runs kind `sync-import` cases holding one statement that violates a shape, a type rule or a grant among valid statements
- **THEN** Rust and the Lean model agree on the refusal and on the unchanged state

#### Scenario: Relay writes a record that breaks its shape
- **WHEN** a relay change set carries a node-custody record whose graph fails the protocol's SHACL shape
- **THEN** the owner refuses the whole change set with `sync/ingest-check` and writes a refusal receipt

### Requirement: The erasure log reaches the relay

The owner's export to the relay SHALL carry every signed erasure request of the owner's erasure log beyond the cursor, as system statements, and the relay SHALL return them over TSP on request, so a restore on a new device replays erasures made after its backup; the log holds signed requests only, never content. Milestone: M3.

#### Scenario: Machine-checked erasure log
- **WHEN** the proofs library builds
- **THEN** theorems `erasure_log_exported` and `restore_replays_erasures` hold with axioms satisfying the proof policy: every request in the owner's log is in the relay's copy after a full exchange, and replaying the relay's copy leaves no readable content for a shredded record

#### Scenario: Differential erasure log
- **WHEN** the oracle runs kind `sync-trace` cases with erasures before and after a backup point, then a restore from the relay's copy
- **THEN** Rust and the Lean model agree on `contentReadable` for every record after the restore

#### Scenario: Restore on a new device
- **WHEN** the owner erased a record after the last backup and restores on a new device from that backup and the relay's erasure log
- **THEN** the record is unreadable on the new device before the store opens for use
