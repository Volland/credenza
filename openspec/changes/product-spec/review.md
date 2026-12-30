# ADR review of the product spec (task 1.1)

Each capability spec was read against the ADRs the proposal lists for it, rule by rule. Every table row is one ADR rule and the requirement (or stated non-goal) that carries it; a name without a prefix is a requirement of the same capability. Reviewed 2026-12-21 by four independent reviewers, one per capability group, with each finding checked against the ADR and spec text before anything was changed.

Requirement counts per capability (`grep -c '^### Requirement:'`) are all at least 8.

## Resolution of findings

| Finding | ADR | Resolution |
|---|---|---|
| tsp-messaging wrote a `duplicateOf` statement per duplicate | 0012 ("duplicates are free") | Fixed: a duplicate writes nothing and returns the original outcome, as mailbox and record-ingest already said |
| Late replies admitted (protocol-definitions) but refused (mailbox) | 0012 | Fixed: protocol-definitions refuses with `reply-after-timeout`, matching the mailbox Lean model |
| Named-query budgets used `maxMillis` (wall clock) | 0008 | Fixed: `maxRows`, `maxSteps`, `maxBindings`, all counted by the evaluator |
| `ResolutionInsecure` vs `ResolutionFailed { reason: "insecure-transport" }` | 0020 | Fixed: tsp-messaging uses the identity-resolution error |
| identity-resolution forbade every connection but TSP, excluding push | 0020 | Fixed: the push sender (opaque wake token only) is named as the other exception |
| Inner message field set, signing input and rule differed between record-ingest and tsp-messaging | 0013 | Fixed: one field set (with `author`), one signing input (`"credenza/message/v1\0" ‖ JCS(M)`); the TSP wrapper is `payload-malformed`, the message fields `malformed-message` |
| Signed message and author signature not kept | 0013 ("synced and re-shared records stay verifiable") | Fixed: kept with the record, with a re-verification scenario |
| No per-type media types or `@context` allowlist | 0004, 0005 | Fixed: types declare `dataFormats` and `contexts`; new requirement record-ingest "Data matches its declared type" |
| ML-DSA-65 envelope signature had no requirement; 0022 missing from the proposal | 0022 | Fixed: "Sealing follows custody" requires it (`signature-suite`); proposal lists 0022 (proposed) |
| Node VID not tied to the relay's domain | 0011 | Fixed: `NodeVidOffDomain` with a scenario |
| Old suite ids after a draft change | 0016 | Fixed: earlier pinned suites and codes stay accepted for verification |
| Grants verified at receipt time (design I3) | 0011 | Fixed 2026-12-22: grants verify at their proof's `created` time like credentials (I3 revised); adr:0011 holds |
| Agent VID may be a `did:webvh` sub-identity | 0011 vs 0014 | Open question → m3-mcp; named in the proposal |
| Composite owner root keys | 0016 (needs 0023) | Fixed 2026-12-22: adr:0023 accepted; requirement identity-resolution "Owner DIDs use the composite log extension", carved into m1-storage-ingest |
| Commit-time constraints as the one enforcement path | 0005 | Settled 2026-12-22: adr:0024 amends adr:0005 (ingest is the single path); merge re-check is an open question → m3-sync |
| Custody pinned per protocol URI | 0003 | Fixed 2026-12-22: `custody-downgrade` unless the install lists the type in `allowCustodyChange` |
| Policy fields `Mode`, `nodeMayAccept`, `cooldown`, `maxDepth` undefined in policy-records | 0006, 0009 | Fixed 2026-12-22: policy-records "Policy sets relationship and delegation settings" (defaults `ownerApproved`, `false`, 24 h, 3) |
| Who signs a relay grant's inline VP | 0019 | Fixed 2026-12-22: grant-lifecycle "Relay grants are admitted as evidence" (sender signs as holder) |
| TTL of unfetched owner-custody blobs on the relay | 0007 | Settled 2026-12-27: mailbox "Unfetched owner-custody payloads expire on the relay" (relay setting `unfetchedTtl`, default 30 days; no envelope hint) |
| `pull` has no filter | 0012 | Settled 2026-12-27: protocol and sender filter after `mayPull` (mailbox "Pull returns visible entries after the cursor") |
| Leases released on grant revocation | (agent-access vs mailbox) | Settled 2026-12-27: mailbox "Leases end when their grant is revoked" |
| In-process binding calls carry no owner authority | 0020 | Carried: record-queries "Owner queries see every present record" (owner keystore), record-ingest "Ingest is the only write path", tsp-messaging "A local app is an agent VID" scenario |
| `openspec:tiramemsu-contract#…` links resolve only after m0-tiramemsu-contract archives | 0010 | Ordering: m0-tiramemsu-contract archives before m3-sync carves owner-sync (carved on 2026-12-30 ahead of it at the owner's request: m3-sync task 1.2 blocks on the archive) |

The tables below are the reviewers' rule maps as checked; the "Findings" line under each is what the reviewer reported, resolved as above.

## owner-storage

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0002 | One tiramemsu file per owner VID | One store per owner VID |
| 0002 | Embeddable core, native and wasm32 | Same storage behaviour on native and wasm32 |
| 0002 | Thin multi-tenant relay terminating TSP | relay-host#One core instance per owner file; tsp-messaging#Owner-custody messages travel nested through the relay |
| 0002 | One writer per file | Single writer per owner store; relay-host#One core instance per owner file |
| 0002 | Physical isolation | One store per owner VID; relay-host#Tenants are isolated |
| 0002 | Erasure and sync per file | Owner-requested erasure; Retention expiry erases content only; owner-sync#Owner export to the relay is exact; owner-sync#Erasure propagates through sync |
| 0002 | Same core in agent and relay | relay-host#One core instance per owner file |
| 0002 | Files on demand, LRU | relay-host#Owner files open on demand |
| 0002 | Per-file backup | Backups are consistent units; relay-host#Per-owner backups are consistent |
| 0002 | Relay system file | relay-host#The system file holds only routing, quotas and registry |
| 0002 | No cross-tenant queries | One store per owner VID; relay-host#Tenants are isolated |
| 0007 | Receipt statements (sender, CID, size, receivedAt, TTL, protocol hint) | record-ingest#Every refusal writes a receipt; mailbox#Every accepted arrival has exactly one entry; tsp-messaging#Owner-custody messages travel nested through the relay; Retention expiry erases content only (TTL for opaque relay entries: finding) |
| 0007 | Content-addressed blob directory | One store per owner VID; Blobs are content addressed |
| 0007 | Ack = graph change plus blob delete | mailbox#Ack keeps the receipt and applies retention |
| 0007 | Retention per protocol | protocol-definitions#Retention is declared per type; Retention expiry erases content only |
| 0007 | Owner custody: blob deleted on ack or TTL | mailbox#Owner-custody entries stay opaque on the relay, mailbox#Ack keeps the receipt and applies retention; Retention expiry erases content only (TTL on the relay: finding) |
| 0007 | Node custody sealed, shredded | Blob content is encrypted under the record key; Retention expiry erases content only; Owner-requested erasure |
| 0007 | Owner-requested erasure for any record | Owner-requested erasure |
| 0007 | Blob first, then graph | Blob before graph; relay-host#Crash recovery keeps write order |
| 0007 | Orphans collected | Orphan blobs are collected on open |
| 0007 | Never forget structure | Structure is never deleted |
| 0007 | File and blobs backed up together | Backups are consistent units; relay-host#Per-owner backups are consistent |

Findings (reviewer): GAP: relay receipts of opaque owner-custody entries carry no TTL or protocol hint, and nothing deletes a blob the owner never fetches (ADR 0007 "deleted on ack or TTL").

## record-ingest

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0004 | Immutable record node | Record nodes are immutable; owner-storage#Blobs are content addressed; Issuer proofs are verified once at ingest |
| 0004 | Quads in a named graph | Projection into the record's named graph |
| 0004 | Each protocol pins its @context allowlist | Projection into the record's named graph; protocol-definitions#Protocol documents are validated at install; openspec:pinned-jsonld#Contexts are pinned by hash (per protocol: finding) |
| 0004 | Contexts never fetched | Projection into the record's named graph; openspec:pinned-jsonld#Unknown contexts are rejected |
| 0004 | Proofs verified once | Issuer proofs are verified once at ingest; Author signature is verified once |
| 0004 | Only verified credentials projected | Only verified credentials are projected |
| 0004 | validFrom/validUntil to valid time | Valid time comes from content |
| 0004 | Supersede/retract cascade | Supersede and retract cascade to the graph |
| 0004 | Data Integrity first; JOSE/COSE/SD-JWT later | Issuer proofs are verified once at ingest; non-goal SD-JWT, JOSE/COSE, ecdsa-sd, BBS |
| 0004 | wasm32 expansion and RDFC | openspec:pinned-jsonld#Native and wasm32 agree |
| 0013 | Inner message fields, JCS, detached composite signature | Messages are strict and bounded; Author signature is verified once; tsp-messaging#Payload is a canonical Credenza message; tsp-messaging#Messages carry a detached composite author signature (field set differs: finding) |
| 0013 | Data covered by CID | Data is bound by CID; tsp-messaging#Payload data is referenced by CID |
| 0013 | VC keeps its issuer proof; separate layers | Author signature is verified once; Issuer proofs are verified once at ingest |
| 0013 | Author = sender unless relay grant | Ingest is the only write path; openspec:authorization-model#Author bound to sender; grant-lifecycle#Relay grants are issued by authors |
| 0013 | JSON + JCS | Messages are strict and bounded; tsp-messaging#Payload is a canonical Credenza message |
| 0013 | Synced and re-shared records stay verifiable | GAP (reviewer) |
| 0013 | Signer evidence into sys:source/confirmedBy | owner-sync#Merge preserves valid time and origin |
| 0016 | Composite signatures, both halves | Author signature is verified once; tsp-messaging#Messages carry a detached composite author signature; openspec:hybrid-signatures#Both halves must verify |
| 0016 | X-Wing seals | tsp-messaging#Sealing follows custody; owner-sync#Change sets travel only between owner and node VIDs over TSP |
| 0016 | Inbound classical VCs tagged | Issuer proofs are verified once at ingest; policy-records#Admission rules see the verified payload; openspec:hybrid-signatures#Proof strength of inbound proofs |
| 0016 | Root keys composite | identity-resolution#Verification methods are hybrid |
| 0016 | Old suite ids kept for verification | GAP (reviewer, minor) |
| 0016 | Signed bundle /2 | owner-sync#Import trusts exactly the peer's key |

Findings (reviewer):
- GAP: no per-protocol @context allowlist (global pin manifest only).
- GAP: the signed message bytes and `authorSig` are not kept, so synced records cannot be re-verified.
- GAP (minor): superseded suite ids.
- Note: record-ingest#Messages are strict and bounded and tsp-messaging#Payload is a canonical Credenza message list different fields (`author`), rule ids and signing inputs.

## protocol-definitions

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0005 | Protocol is a signed JSON-LD record | Protocols are owner-signed records |
| 0005 | types: media type | GAP (reviewer) |
| 0005 | types: pinned contexts | Protocol documents are validated at install (per type: finding) |
| 0005 | types: SHACL shape | Shapes use a closed SHACL subset; record-ingest#Ingest is the only write path |
| 0005/0003 | types: custody | Custody is declared per type |
| 0005/0007 | types: retention | Retention is declared per type; policy-records#Retention overrides only shorten |
| 0005 | types: inbox open | Open inboxes still need a relationship |
| 0005 | structure and $actions | Structure and actions follow DWN semantics; Protocol documents are validated at install |
| 0005 | Named Datalog predicates | Named predicates are bounded queries; policy-records#Named predicates are computed by the core |
| 0005 | Named queries | Named queries are declared with budgets |
| 0005 | One enforcement path: tiramemsu commit-time constraints | GAP (reviewer) |
| 0005 | Identity = URI + hash | Protocol identity is URI plus hash; record-ingest#Admission is recorded with the record |
| 0005 | New versions for new messages only | New versions apply to new messages only |
| 0005 | DWN converter, not wire compatibility | non-goal the DWN protocol converter; tsp-messaging#TSP is the only party-to-party protocol |
| 0005 | Small enough for Lean | Shapes use a closed SHACL subset; Named predicates are bounded queries; Compilation to the Lean protocol model |
| 0003 | Node delegation VC | grant-lifecycle#Node delegation is a grant; relay-host#Owners onboard over TSP with a node delegation |
| 0003 | Custody per protocol | Custody is declared per type |
| 0003 | Node messages processed on relay | tsp-messaging#Sealing follows custody; relay-host#Custody routing implements route; relay-host#Node-custody processing is bounded by the delegation grant |
| 0003 | Owner messages nested, opaque | tsp-messaging#Owner-custody messages travel nested through the relay; mailbox#Owner-custody entries stay opaque on the relay |
| 0003 | Owner keys never on relay | relay-host#The relay never holds owner keys |
| 0003 | Revocation cuts node off | relay-host#Node-custody processing is bounded by the delegation grant; owner-sync#Revoked node delegation stops sync |
| 0003 | One ingest pipeline | record-ingest#Ingest is the only write path; relay-host#One core instance per owner file |
| 0003 | Mitigation: pin custody per URI | partly (finding, minor) |
| 0003 | Lean: relay ingest of owner custody is a receipt | Custody is declared per type; openspec:authorization-model#Relay never projects owner-custody messages; mailbox#Owner-custody entries stay opaque on the relay |

Findings (reviewer):
- GAP: a type's media type is never declared or enforced; a sender-chosen `dataFormat` picks the ingest path.
- GAP: ADR 0005 "one enforcement path: tiramemsu commit-time constraints" — specs enforce in the ingest pipeline only; merges are not re-checked.
- GAP (minor): no custody pin per protocol URI.

## grant-lifecycle

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0006 | Grant is a CredenzaGrant VC with scope | Grants are CredenzaGrant credentials |
| 0006 | Stored under credenza:grants | Grants are stored under credenza:grants |
| 0006 | Each link a subset, checked at write | Attenuation is checked when a grant is written; openspec:authorization-model#Grant chains attenuate |
| 0006 | Max depth set by policy | Attenuation is checked when a grant is written; openspec:authorization-model#Delegation depth is bounded (policy side: finding) |
| 0006 | Message carries a grant hash | Messages reference grants by hash |
| 0006 | Inline VP on first contact | First contact presents the chain inline |
| 0006 | Revocation retracts; sub-grants fall | Revocation is a recorded retraction; openspec:authorization-model#Revocation cascades |
| 0006 | admittedUnder on every record | Grant use is traceable; record-ingest#Admission is recorded with the record |
| 0006 | Writes under revoked grant kept and flagged | Writes under a revoked grant are kept and flagged |
| 0006 | Revoked grantee loses read access | Revocation removes read access immediately; record-queries#Revocation ends query access; mailbox#Subscriptions end when their grant is revoked |
| 0006 | Node delegation is a grant | Node delegation is a grant; relay-host#Owners onboard over TSP with a node delegation |
| 0006 | One query for provenance; revoking removes sub-tree | Grant use is traceable; Revocation is a recorded retraction |
| 0006 | Status lists deferred | non-goal grant status lists |
| 0019 | Grant kind delegation or relay | Grants are CredenzaGrant credentials; Grant ingest yields the model grant |
| 0019 | Owner delegation form | Node delegation is a grant; openspec:authorization-model#Author bound to sender |
| 0019 | Author relay grant, single link | Relay grants are issued by authors; openspec:authorization-model#Relay grants are single-link |
| 0019 | Relay grant proof, unrevoked, window | openspec:authorization-model#Relay grants are single-link; Grant ingest yields the model grant; Revocation is a recorded retraction |
| 0019 | Relay grant never authorizes the write | Relay grants are issued by authors; openspec:authorization-model#Admission carries a sound witness |
| 0019 | Relay grant outside delegation chains | Relay grants are issued by authors; openspec:authorization-model#Grant chains attenuate |
| 0019 | Relay grant reaches the store as inline VP | Relay grants are issued by authors; First contact presents the chain inline |
| 0019 | Node delegation covers forwarding and sync | Node delegation is a grant; owner-sync#Revoked node delegation stops sync |
| 0019 | Replay protection by hash | tsp-messaging#Replays are idempotent |

Findings (reviewer):
- CONTRADICTION (see identity-resolution 1): grant proofs verified at receipt time.
- GAP: ADR 0006 "maximum depth set by policy": no policy-records requirement defines `maxDepth` or its default.
- Note: VP ingest of a relay grant vs the credenza:grants write rule and who signs the VP.

## policy-records

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0009 | Signed record under credenza:policy | Policy is an owner-signed record |
| 0009 | Versioned by supersede | Policy versions supersede and are judged at node time |
| 0009 | Compiled with the predicate engine | Policy compiles to the model policy; Named predicates are computed by the core; protocol-definitions#Named predicates are bounded queries |
| 0009 | Stage 1: relationship state | openspec:authorization-model#Relationship required before admission; relationships#Accepted peers are exactly the admission relationships; tsp-messaging#Stage-one policy sees only envelope fields; Absent policy is the empty policy |
| 0009 | Stage 1: rate | Rate limits use node-time windows |
| 0009 | Stage 1: size, quota, block list | Size, quota and block list at the envelope; Envelope rules must be envelope-observable; relay-host#Quotas are enforced at the envelope stage |
| 0009 | Stage 2: trusted issuers, VC from strangers | Admission rules see the verified payload |
| 0009 | Stage 3: retention overrides, notifications | Post-admission effects never refuse; Retention overrides only shorten |
| 0009 | Stage 3: forwarding | Post-admission effects never refuse; non-goal push forwarding of content |
| 0009 | Policy only restricts | Policy has no allow rules; openspec:authorization-model#Policy only restricts |
| 0009 | Every refusal recorded with stage and rule | Every refusal is recorded; record-ingest#Every refusal writes a receipt; openspec:authorization-model#Refusals name stage and rule |
| 0009 | Relationship before any write | protocol-definitions#Open inboxes still need a relationship; openspec:authorization-model#Relationship required before admission |
| 0009 | Acceptance mode by policy | relationships#Inbound requests follow the acceptance mode, …VP-gated…, …Pending… (policy side: finding) |
| 0009 | Why allowed / why refused | record-ingest#Admission is recorded with the record; Every refusal is recorded |
| 0009 | No anonymous drop-box | protocol-definitions#Open inboxes still need a relationship |

Findings (reviewer): GAP: acceptance settings (`mode`, `nodeMayAccept`, `cooldown`) and `maxDepth` come "from the compiled policy record" but no policy-records requirement defines them or their defaults.

## identity-resolution

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0011 | Owner did:webvh | DID methods follow the role |
| 0011 | Node did:web or did:webvh | DID methods follow the role |
| 0011 | Node VID on the relay's domain | GAP |
| 0011 | Agents and pairwise did:peer:2 | DID methods follow the role (agent-access conflict: finding) |
| 0011 | did:peer:2 from the handshake | Pairwise identifiers come from the handshake; relationships#Nested relationships require an accepted outer relationship |
| 0011 | tsp_sdk | tsp-messaging#TSP is the only party-to-party protocol |
| 0011 | Resolved docs as records with valid time | Resolved documents are stored with valid time; Logs never shrink or fork |
| 0011 | Bitemporal key check | Credential proofs verify against the key valid at creation; Messages verify against the key valid at receipt; owner-sync#Import trusts exactly the peer's key (grants: finding) |
| 0011 | Routes in owner document | Routes are published in the owner document; tsp-messaging#Routes come from the owner's DID document |
| 0011 | Rotation never invalidates history | Messages verify against the key valid at receipt; Pre-rotation is enforced; did:webvh logs are verified in full; Logs never shrink or fork |
| 0011 | tsp_sdk wasm32/PQ spike | settled in design (adr:0022) |
| 0016 | X-Wing for every seal | Verification methods are hybrid; Pairwise identifiers come from the handshake; tsp-messaging#Sealing follows custody; openspec:hybrid-signatures#X-Wing seal |
| 0016 | Composite on every signature | Verification methods are hybrid; tsp-messaging#Messages carry a detached composite author signature; grant-lifecycle#Grants are CredenzaGrant credentials; policy-records#Policy is an owner-signed record; protocol-definitions#Protocols are owner-signed records; owner-sync#Import trusts exactly the peer's key; openspec:hybrid-signatures#Both halves must verify |
| 0016 | ML-DSA-65 | Verification methods are hybrid; openspec:hybrid-signatures#Composite signature encoding |
| 0016 | VC proof set | grant-lifecycle#Grants are CredenzaGrant credentials (composite proof per the ADR's grants bullet) |
| 0016 | Inbound classical VCs tagged | Verification methods are hybrid; Credential proofs verify against the key valid at creation; record-ingest#Issuer proofs are verified once at ingest; policy-records#Admission rules see the verified payload; openspec:hybrid-signatures#Proof strength of inbound proofs |
| 0016 | Composite root keys | GAP (reviewer; check ADR 0023) |
| 0016 | Old suite ids kept for verification | GAP |

Findings (reviewer):
1. CONTRADICTION: "Messages verify against the key valid at receipt" covers grants; ADR 0011 checks a signature against the key valid when it was made.
2. CONTRADICTION: agent-access#The MCP server is an agent VID allows a did:webvh sub-identity; ADR 0011 and DID methods follow the role allow agents only did:peer:2.
3. GAP: node VID on the relay's domain.
4. GAP: composite owner did:webvh update and pre-rotation keys.
5. GAP: superseded suite ids stay verifiable.

## tsp-messaging

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0011 | TSP stack is OWF `tsp_sdk` | TSP is the only party-to-party protocol; proposal P10 pins the version |
| 0011 | Owner `did:webvh`, node `did:web(vh)`, agent/pairwise `did:peer:2` | identity-resolution#DID methods follow the role |
| 0011 | Resolved DID docs stored as records with valid time; bitemporal key check | identity-resolution#Resolved documents are stored with valid time, identity-resolution#Messages verify against the key valid at receipt; Messages carry a detached composite author signature |
| 0011 | Routes for nested TSP published in owner's DID document | Routes come from the owner's DID document; identity-resolution#Routes are published in the owner document |
| 0013 | Message fields, JCS-canonicalized | Payload is a canonical Credenza message |
| 0013 | Detached composite signature by the author VID | Messages carry a detached composite author signature; record-ingest#Author signature is verified once |
| 0013 | Data covered by CID | Payload data is referenced by CID; Large data travels in CID-addressed chunks |
| 0013 | A VC inside keeps its own issuer proof | Payload data is referenced by CID; record-ingest#Issuer proofs are verified once at ingest |
| 0013 | Author = TSP sender unless a relay grant | openspec:authorization-model#Author bound to sender, openspec:authorization-model#Relay grants are single-link; grant-lifecycle#Relay grants are issued by authors |
| 0013 | Encoding is JSON + JCS | Payload is a canonical Credenza message |
| 0020 | Every exchange between parties is TSP | TSP is the only party-to-party protocol; owner-sync#Change sets travel only between owner and node VIDs over TSP; agent-access#Store access goes over TSP |
| 0020 | Any TSP transport; the carrier is not an API | TSP is the only party-to-party protocol |
| 0020 | No second API | TSP is the only party-to-party protocol; openspec:language-bindings#No transport in bindings |
| 0020 | Local adapters act under their own agent VID | TSP is the only party-to-party protocol; agent-access#The MCP server is an agent VID, agent-access#Store access goes over TSP, agent-access#MCP is served on local stdio only |
| 0020 | In-process binding calls carry no owner authority except the owner's own app | GAP F2 |
| 0020 | Exception: DID resolution over HTTPS | Only two exceptions use other transports; identity-resolution#Resolution is the only HTTPS exchange |
| 0020 | Exception: push wake tokens | Push wake tokens carry no content; Only two exceptions use other transports (note F3) |
| 0020 | Bindings and MCP ship a TSP client | agent-access#MCP is served on local stdio only; openspec:language-bindings#No transport in bindings |
| 0020 | Large query results need paging | record-queries#Every visible match is returned, record-queries#Pagination is stable under appends |
| 0022 | Seal is X-Wing | Sealing follows custody; openspec:hybrid-signatures#X-Wing seal |
| 0022 | Envelope signature ML-DSA-65; built with `pq` | GAP F1 |
| 0022 | Composite signature on the inner message | Messages carry a detached composite author signature |

Findings (reviewer):
- F1 GAP: ADR 0022 ML-DSA-65 envelope signature has no requirement (design prose only); proposal's ADR list omits 0022.
- F2 GAP (partial): ADR 0020 "in-process call ... carries no owner authority except the owner's own app holding the owner keystore" has no scenario.
- F3 note: identity-resolution#Resolution is the only HTTPS exchange forbids the push exception; "No store API outside TSP" allows HTTP clients only in cz-tsp/cz-resolve (open question already); error name mismatch ResolutionInsecure vs ResolutionFailed{insecure-transport}.

## relay-host

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0002 | One tiramemsu file per owner VID | One core instance per owner file; owner-storage#One store per owner VID |
| 0002 | Embeddable core, native and wasm32 | owner-storage#Same storage behaviour on native and wasm32; openspec:build-toolchain#Core crates are portable and effect-free |
| 0002 | Thin multi-tenant relay, same core | One core instance per owner file |
| 0002 | Relay terminates TSP | tsp-messaging#Owner-custody messages travel nested through the relay; tsp-messaging#TSP is the only party-to-party protocol |
| 0002 | One writer per file | One core instance per owner file; owner-storage#Single writer per owner store |
| 0002 | Physical isolation | Tenants are isolated; owner-storage#One store per owner VID |
| 0002 | Erasure and sync per file | owner-storage#Owner-requested erasure; owner-sync#Erasure propagates through sync |
| 0002 | Files on demand, LRU | Owner files open on demand |
| 0002 | Per-file backup | Per-owner backups are consistent; owner-storage#Backups are consistent units |
| 0002 | Relay system file | The system file holds only routing, quotas and registry; Quotas are enforced at the envelope stage |
| 0003 | Node VID; owner keys never on relay | The relay never holds owner keys; identity-resolution#DID methods follow the role |
| 0003 | Node delegation VC | Owners onboard over TSP with a node delegation; grant-lifecycle#Node delegation is a grant |
| 0003 | Custody per protocol | protocol-definitions#Custody is declared per type |
| 0003 | Node messages processed on relay | Custody routing implements route; Node-custody processing is bounded by the delegation grant; tsp-messaging#Sealing follows custody |
| 0003 | Owner messages nested, opaque | Custody routing implements route; tsp-messaging#Owner-custody messages travel nested through the relay; mailbox#Owner-custody entries stay opaque on the relay |
| 0003 | Revocation cuts the node off | Node-custody processing is bounded by the delegation grant; owner-sync#Revoked node delegation stops sync |
| 0003 | One ingest pipeline | One core instance per owner file |
| 0003 | Lean: relay ingest of owner custody yields only a receipt | openspec:authorization-model#Relay never projects owner-custody messages; Custody routing implements route |
| 0003 | Mitigation: pin custody per protocol URI | not carried (mitigation, not a rule) |

Findings (reviewer): none. Note: a superseding protocol version could switch a type from owner to node custody unchecked.

## relationships

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0009 | Relationship before any write | Accepted peers are exactly the admission relationships; openspec:authorization-model#Relationship required before admission; protocol-definitions#Open inboxes still need a relationship |
| 0009 | Auto, VP-gated or owner-approved by policy | Inbound requests follow the acceptance mode; VP-gated acceptance requires a verified presentation; Pending requests are approved or declined |
| 0009 | Policy only restricts | policy-records#Policy has no allow rules; openspec:authorization-model#Policy only restricts |
| 0009 | Every refusal recorded | Every relationship event is recorded at node time; policy-records#Every refusal is recorded; record-ingest#Every refusal writes a receipt |
| 0009 | Stage 1 envelope checks | Accepted peers are exactly the admission relationships; Blocked VIDs never reach accepted; Cancel ends a relationship immediately; tsp-messaging#Stage-one policy sees only envelope fields; policy-records#Size, quota and block list at the envelope; policy-records#Rate limits use node-time windows |
| 0009 | Stages 2 and 3 | policy-records#Admission rules see the verified payload, policy-records#Post-admission effects never refuse |
| 0009 | Policy record, superseded, compiled | policy-records#Policy is an owner-signed record, policy-records#Policy versions supersede and are judged at node time, policy-records#Policy compiles to the model policy, policy-records#Named predicates are computed by the core |
| 0009 | No anonymous drop-box | protocol-definitions#Open inboxes still need a relationship; Accepted peers are exactly the admission relationships |
| 0011 | Pairwise did:peer:2 from the handshake | Nested relationships require an accepted outer relationship; identity-resolution#Pairwise identifiers come from the handshake |
| 0011 | tsp_sdk control messages | Control messages must be authenticated; P10 |
| 0011 | Bitemporal key check | Control messages must be authenticated; identity-resolution#Messages verify against the key valid at receipt |
| 0011 | DID methods by role | identity-resolution#DID methods follow the role |
| 0011 | Routes in owner DID document | tsp-messaging#Routes come from the owner's DID document |

Findings (reviewer): none. Note: Mode, nodeMayAccept and cooldown come "from the compiled policy record" (design) but policy-records has no requirement defining them.

## mailbox

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0012 | One monotonic sequence per owner, the tx number | The mailbox sequence is the transaction number |
| 0012 | Delivery by `pull(after, filter, limit)` | Pull returns visible entries after the cursor (no `filter`: finding) |
| 0012 | Delivery by `subscribe` | Subscriptions end when their grant is revoked; record-queries#Subscriptions deliver exactly the visible admissions |
| 0012 | Optional push as a stage-3 rule | policy-records#Post-admission effects never refuse; tsp-messaging#Push wake tokens carry no content; non-goal push forwarding of content |
| 0012 | At-least-once | Paging from the last sequence loses nothing |
| 0012 | Idempotent by message hash | Duplicate arrivals are idempotent; record-ingest#Re-ingest is idempotent |
| 0012 | FIFO per sender only | Order is FIFO per sender only |
| 0012 | Ack per message or up to a cursor | Ack keeps the receipt and applies retention; Ack up to a cursor covers only what the acker may ack |
| 0012 | Ack drives until-ack retention | Ack keeps the receipt and applies retention; owner-storage#Retention expiry erases content only |
| 0012 | Request/response pairs; reply is a child | protocol-definitions#Request and response pairs |
| 0012 | Request TTL writes timedOut | Requests time out at their deadline; protocol-definitions#Request and response pairs |
| 0012 | Competing consumers: claim with leases in the volatile table | Leases are exclusive and expire at node time |
| 0012 | Subscription ends on revocation | Subscriptions end when their grant is revoked |
| 0012 | Duplicates are free (`Existing`) | Duplicate arrivals are idempotent (tsp-messaging conflicts: finding) |
| 0012 | Leases leave no history | Leases are exclusive and expire at node time |
| 0012 | Agents are idempotent consumers | duty on consumers; Paging from the last sequence loses nothing |
| 0012 | No exactly-once, no global order | not promised: FIFO per sender only, at-least-once paging |
| 0007 | Retention declared per protocol | protocol-definitions#Retention is declared per type |
| 0007 | Receipts in graph, bytes in blobs | Every accepted arrival has exactly one entry; owner-storage#Blobs are content addressed, record-ingest#Record nodes are immutable, record-ingest#Every refusal writes a receipt |
| 0007 | Owner custody: blob deleted on ack/TTL, receipt stays | Ack keeps the receipt and applies retention; Owner-custody entries stay opaque on the relay; owner-storage#Retention expiry erases content only |
| 0007 | Node custody: sealed, shredded on ttl/until-ack | owner-storage#Blob content is encrypted under the record key, owner-storage#Retention expiry erases content only, owner-storage#Structure is never deleted |
| 0007 | Owner-requested erasure | owner-storage#Owner-requested erasure |
| 0007 | Blob first, then graph | owner-storage#Blob before graph |
| 0007 | Orphans collected on startup | owner-storage#Orphan blobs are collected on open |
| 0007 | Ack = retraction plus blob delete | Ack keeps the receipt and applies retention |

Findings (reviewer):
- GAP: ADR 0012 `pull(after, filter, limit)`; spec and Lean `Op.pull` have no filter.
- CONTRADICTION: tsp-messaging#Replays are idempotent appends a `duplicateOf` receipt statement per duplicate; ADR 0012 "Duplicates are free (`Existing`)", mailbox#Duplicate arrivals are idempotent and record-ingest#Re-ingest is idempotent write nothing.
- Cross-capability: protocol-definitions#Request and response pairs admits a late reply flagged `late`; mailbox#Late and unmatched replies are refused refuses it.
- Note: per owner file, two sequences (device and relay); cursors valid only on their host.

## record-queries

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0008 | Tier 1 records API | Query results are visible to the caller; Every visible match is returned; Read hides existence; Subscriptions deliver exactly the visible admissions; Valid time selects with asOf; Transaction-time travel never revives access; Invalid requests are rejected before evaluation |
| 0008 | Tier 2 named queries in protocols | Named queries see only the grantee view; protocol-definitions#Named queries are declared with budgets |
| 0008 | Tier 2 reviewed by the owner | Named queries require approval and the query action |
| 0008 | Tier 2 fixed budgets | Query budgets are deterministic; protocol-definitions#Named queries are declared with budgets |
| 0008 | Tier 3 later | non-goal tier-3 raw queries |
| 0008 | Tiers 1 and 2 first | milestones (tier 1 M1, tier 2 M3) |
| 0008 | View clipped to grant start unless history | Grant start clips query results; openspec:authorization-model#Grantee view is clipped to grant start |
| 0008 | Leakage decided at protocol design time | Named queries require approval and the query action; Responses depend only on the grantee view; Read hides existence |
| 0008 | Tier 3 needs its own leak analysis | non-goal tier-3 raw queries |
| 0008 | No filtered raw queries | Responses depend only on the grantee view |

Findings (reviewer): none. Cross-capability: protocol-definitions#Named queries are declared with budgets uses `maxRows`/`maxMillis`/`maxSteps` (wall clock, no bindings); record-queries#Query budgets are deterministic requires rows/steps/bindings and never wall-clock time.

## owner-sync

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0010 | Owner core holds everything | Relay exports only node records and receipts; Owner origin takes precedence in conflicts; mailbox#Owner-custody entries stay opaque on the relay |
| 0010 | Relay holds system protocols, node graphs, receipts | Owner-custody content never reaches the relay; relay-host#System protocols are owner-authored only |
| 0010 | Decrypted owner content never on the relay | Owner-custody content never reaches the relay |
| 0010 | Sync between owner VID and node VID over TSP | Change sets travel only between owner and node VIDs over TSP |
| 0010 | Change sets are export_changes in signed bundles | Owner export to the relay is exact; Import trusts exactly the peer's key |
| 0010 | Trust policy names exactly the peer's key | Import trusts exactly the peer's key |
| 0010 | Conflicts only on node-custody records | Conflicts arise only on node-custody records |
| 0010 | Conflicts via View::conflicts with evidence | Owner origin takes precedence in conflicts |
| 0010 | Origin precedence, owner over node | Owner origin takes precedence in conflicts; Owner and relay converge |
| 0010 | One relay per owner in v1 | non-goal more than one relay per owner; Change sets travel only between owner and node VIDs over TSP |
| 0010 | Origins per node VID | Merge preserves valid time and origin |
| 0010 | Filtered export is an M0 prerequisite | Owner export to the relay is exact (cites openspec:tiramemsu-contract, still an open change) |
| 0010 | System records cannot conflict | Conflicts arise only on node-custody records; Relay exports only node records and receipts |

Findings (reviewer): none. Note: openspec:tiramemsu-contract#… links resolve only once m0-tiramemsu-contract archives, so it must archive before m3-sync carves.

## agent-access

| ADR | Rule (short) | Carried by |
|---|---|---|
| 0014 | Own VID per agent | The MCP server is an agent VID; identity-resolution#Pairwise identifiers come from the handshake |
| 0014 | Grant VC per agent | Tools act under the agent's grant; Grants are requested, never self-issued; grant-lifecycle#Grant requests need owner approval |
| 0014 | Agent writes admitted like any party | The MCP server is an agent VID; Store access goes over TSP |
| 0014 | Owner keys in a separate keystore | Owner signing stays in the owner keystore; The MCP server is an agent VID; relay-host#The relay never holds owner keys; non-goal browser packages |
| 0014 | Admin tools only with --allow-admin | Admin tools require allow-admin |
| 0014 | Human confirmation per admin call | Every admin call needs human confirmation |
| 0014 | MCP never signs with owner keys | Owner signing stays in the owner keystore |
| 0014 | Fixed tool set | Agent tools are a fixed set |
| 0014 | Provenance on returned content | Inbound content is returned with provenance |
| 0014 | Content is never instructions | Inbound content is data, never instructions |
| 0014 | Audit via admittedUnder | Agent actions are auditable; grant-lifecycle#Grant use is traceable |
| 0014 | Revoking is one retraction | Revoking the agent's grant cuts it off; grant-lifecycle#Revocation is a recorded retraction |
| 0014 | A2A agent cards deferred | non-goal A2A agent cards |
| 0020 | No second API | MCP is served on local stdio only; Store access goes over TSP; tsp-messaging#TSP is the only party-to-party protocol |
| 0020 | Relay HTTP carries only TSP | tsp-messaging#TSP is the only party-to-party protocol |
| 0020 | MCP under its own agent VID over TSP | The MCP server is an agent VID; Store access goes over TSP |
| 0020 | Apps on bindings are agent VIDs | tsp-messaging#TSP is the only party-to-party protocol |
| 0020 | In-process calls carry no owner authority except the owner's app | record-queries#Owner queries see every present record; record-ingest#Ingest is the only write path; openspec:authorization-model#Author bound to sender |
| 0020 | Exceptions: DID HTTPS, push wake tokens | tsp-messaging#Only two exceptions use other transports; tsp-messaging#Push wake tokens carry no content; identity-resolution#Resolution is the only HTTPS exchange |
| 0020 | MCP ships a TSP client | MCP is served on local stdio only |
| 0020 | Paging over TSP | record-queries#Every visible match is returned; record-queries#Pagination is stable under appends |

Findings (reviewer): none. Note: agent-access#Revoking the agent's grant cuts it off requires its leases be released; mailbox#Leases are exclusive and expire at node time has no release-on-revocation rule.

