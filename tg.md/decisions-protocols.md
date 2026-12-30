---
type: Decision
status: accepted
date: 2026-12-23
openspec: [protocol-definitions, grant-lifecycle, policy-records]
---
# M1 protocol, grant and policy decisions

Design decisions D1–D28 of the `m1-protocols-grants-policy` change: how protocols, grant credentials and policy records are defined, checked and compiled.

## Identity = URI + hash of JCS(document − proof)

Re-signing does not change identity, and neither does re-serialization. A protocol is never resolved by URI alone.

- motivated_by:: [[decisions#Layered protocols]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]

<option id="jcs-hash-sans-proof" outcome="chosen">

The hash stays stable across signatures and serializations, and matches how messages are signed (JCS).

</option>

<option id="rdfc-hash" outcome="rejected">

Hash the RDFC-canonical form. The protocol document is configuration, not a credential, and RDFC is expensive with a large attack surface.

</option>

## Layers, each compiled separately

The layers are:

1. `structure`/`$actions`, compiled to the Lean `Protocol`;
2. the SHACL subset, for data shape;
3. named predicates, as bounded unions of conjunctive patterns that fill `State.facts`;
4. named queries with budgets (M3).

Only layer 1 enters `decide` directly. Layer 3 enters it as facts.

- motivated_by:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="closed-shacl-subset" outcome="chosen">

Eleven SHACL features, with no `sh:pattern` (regular expressions are a denial-of-service and portability risk), no SPARQL constraints and no complex paths. This keeps validation linear and modellable.

</option>

<option id="full-shacl" outcome="rejected">

Full SHACL Core or SHACL-SPARQL. Unbounded cost, and impossible to keep small enough for a Lean model (ADR 0005's risk).

</option>

<option id="nonrecursive-predicates" outcome="chosen">

Named predicates are non-recursive unions of at most 8 conjunctive patterns, with no negation. They are evaluated before `decide` into `State.facts`, which the M0 model already takes as input.

</option>

<option id="datalog-recursive" outcome="rejected">

Stratified recursive Datalog. Not needed for any known v1 policy (trusted issuers, required VCs), and it multiplies evaluation cost and proof effort.

</option>

## Custody defaults to owner

A type that forgets to declare custody never exposes content to the relay. `node` takes effect only when the node delegation grant covers the type.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

## Versions retire forward

`supersedes: <hash>` retires the old hash for new writes (`protocol-retired`). Old records keep `admittedUnder` the old hash and are never re-validated.

- motivated_by:: [[decisions#Layered protocols]]

<option id="retire-on-supersede" outcome="chosen">

Exactly one version accepts writes at a time, so senders cannot pick the weaker of two versions.

</option>

<option id="all-versions-live" outcome="rejected">

Accept any installed hash. A sender could keep writing under a version the owner replaced, for example to bypass a tighter rule.

</option>

## System protocols are built in

`credenza:protocols`, `credenza:grants`, `credenza:policy`, `credenza:relationships` and `credenza:did`. They have release-fixed hashes, `custody: node` (the relay holds system protocols, per ADR 0010) and are owner-only.

`credenza:protocols` also carries the `queryApproval` type (m3-named-queries), which is why its hash changed.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Restrict-only policy]]

## Install is an owner-signed record

Agents use admin tools only through `agent-access`, which obtains an owner signature after human confirmation. The installing record's author is therefore still the owner.

- motivated_by:: [[decisions#Agents as delegated VIDs]]

## Ingest is the single enforcement path (adr:0024)

Compiled types, `$actions`, shapes and predicates are enforced only in the ingest pipeline, where `decide` and `route` run; they are not also installed as tiramemsu commit-time constraints.

Merged change sets, the only writes that bypass ingest, are re-checked by `m3-sync`. Settled with the owner on 2026-12-22; adr:0024 amends adr:0005.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}
- motivated_by:: [[decisions#Layered protocols]]

## Custody downgrade needs an owner override

A version that moves a type from `owner` to `node` custody fails install with `custody-downgrade` unless the owner-signed install names the type in `allowCustodyChange`. Moving from `node` to `owner` needs nothing.

This is the mitigation adr:0003 asks for. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

<option id="owner-override" outcome="chosen">

The guard is on by default, and an intended change stays one explicit word in the signed install.

</option>

<option id="policy-pin" outcome="rejected">

A policy field pinning custody per protocol URI. The guard would be off until the owner writes such a policy.

</option>

<option id="custody-immutable" outcome="rejected">

Custody never changes across versions. A deliberate move would need a new protocol URI and would orphan the old records' history.

</option>

## The grant credential is the source; the model Grant is derived

The stored record keeps the original credential bytes (record plus projection); the M0 `Grant` value is a pure function of the stored record and the issuer-key verification result. Nothing else feeds `State.grants`.

- motivated_by:: [[decisions#Grants as VCs]] {weight: primary}
- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="derive-from-record" outcome="chosen">

`cz-grants::to_model(&GrantRecord, proof_ok) -> cz_model::Grant`, total, with a mapping table (below). The oracle sees exactly what `decide` sees.

</option>

<option id="separate-grant-table" outcome="rejected">

A side table of parsed grants updated on write. A second source of truth that can drift from the records under revocation and sync.

</option>

Mapping table (credential → `Grant`):

| Credential | Model |
|---|---|
| multihash(sha2-256, JCS(credential)) | `id` |
| `kind` | `kind` (`delegation` \| `relay`) |
| `issuer` | `issuer` |
| `credentialSubject.id` | `grantee` |
| `scope.protocol` (hash form of the protocol URI+hash) | `scope.protocol` |
| `scope.protocolPath` | `scope.path` |
| `scope.actions` | `scope.actions` |
| `scope.validFrom`, `scope.validUntil` (RFC 3339 → ms since epoch, UTC) | `scope.window.start`, `scope.window.stop` |
| `scope.mayDelegate` (default 0) | `scope.depth` |
| `scope.history` (default false) | `scope.history` |
| `scope.conditions` (compiled with the policy predicate compiler, default `always`) | `scope.condition` |
| `scope.filter` (default `any`) | `scope.filter` |
| `parent` | `parent` |
| composite proof verified under the issuer key valid at the proof's `created` time, no later than receipt (identity-resolution) | `proofOk` |

## Attenuation is checked twice: at write time and at decision time

Write-time checks give a clear refusal (`grant-not-attenuated`) and keep bad chains out of the store; `ChainValid` in `decide` stays the authority, so a chain arriving through sync or an older store is still judged by the proven model.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="write-and-decide" outcome="chosen">

Write-time check reuses `cz-authz::within` (the Rust refinement of the Lean `within`), so the two cannot disagree.

</option>

<option id="decide-only" outcome="rejected">

Store any grant and refuse only when used. Invalid grants would pile up and the owner would learn of a bad sub-grant only when an agent fails.

</option>

## Inline chain presentation by VP, cached as records

The author presents the chain once in a VP it signs; grants are then stored records and later messages name only the leaf id.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="vp-first-contact" outcome="chosen">

VP on first contact; the core ingests grants before calling `decide`, in the same transaction as the message, so a refused message leaves no grants behind.

</option>

<option id="fetch-chain" outcome="rejected">

Fetch missing chain links from the issuer. That is a network exchange outside TSP (adr:0020) and leaks who is using which grant.

</option>

## Revocation writes (id, tr) for the whole subtree in one transaction

Derived-belief support in tiramemsu retracts sub-grants; the core additionally appends `(id, tr)` per descendant so `State.revoked` is explicit for the model.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="explicit-revoked-list" outcome="chosen">

Explicit list, same `tr` for the subtree; matches the M0 `revoked : List (Hash × Time)`.

</option>

<option id="implicit-by-support" outcome="rejected">

Rely on derived-belief retraction only. The model would have to replay support to know when a sub-grant stopped, and the timestamp would not be in the case format.

</option>

## Relay grants and grant requests share credenza:grants

Paths `grant`, `revocation`, `request`, `request/decline`; relay grants are `grant` records with `kind: relay`. Requests are records with no authority, answered by child records, so the request/response and timeout machinery of the mailbox applies.

- motivated_by:: [[decisions#Relay grants]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

<option id="one-builtin-protocol" outcome="chosen">

One built-in protocol, compiled like any other.

</option>

<option id="separate-relay-protocol" outcome="rejected">

A separate `credenza:relay-grants`. Two places to search for authority, with no gain.

</option>

## Grant context urn:credenza:context:grants:v1

The grant credential's context is a URN, built into the pin manifest by hash and never fetched; a new version gets a new URN. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}

## Revocations name the revoker

A revocation records `revokedBy` with the revoking VID beside `(id, tr)`, so the owner sees in its own store which issuer revoked a sub-grant; no separate message is sent. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Grants as VCs]]

## Relay grants arrive as holder-signed evidence

The sender signs the inline VP as holder of the author's relay grant.

Ingest stores it as `kind: relay` evidence under its own rule (proof by the author, subject equal to the holder and the TSP sender), exempt from the delegation write rule, because it authorizes nothing by itself. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Relay grants]] {weight: primary}

<option id="holder-signed" outcome="chosen">

Standard VC holder binding, and nothing is needed from the author beyond issuing the grant once.

</option>

<option id="author-preregisters" outcome="rejected">

The author writes the grant into the owner's store first. Most authors hold no write grant on `credenza:grants`.

</option>

<option id="author-signs-vp" outcome="rejected">

The author signs each VP. The author would have to be online whenever a new relay starts.

</option>

## Unresolvable issuers are refused, not held

In M1 issuer keys come only from the owner store (owner, `did:peer:2`, owner-imported `did:webvh` logs).

An unknown issuer is refused with `issuer-unresolvable`, and since refusals are re-evaluated on redelivery, the grant is admitted once the owner imports the issuer's DID. M2 resolves issuers over HTTPS. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]]

<option id="refuse-and-reevaluate" outcome="chosen">

No pending state for later checks to exclude.

</option>

<option id="hold-pending" outcome="rejected">

Store unverified grants until the key arrives. Every later check would have to exclude them.

</option>

## One compiler, deny-only language, closed predicate catalogue

Policy records compile with the protocol predicate engine into the M0 `Policy`. The surface language has only deny rules, so restrict-only holds by construction and by the M0 theorem.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[decisions#Layered protocols]]

<option id="deny-only-compiled" outcome="chosen">

Rules `{id, stage, deny: <Cond>}`; `Cond` mirrors the Lean `Cond` constructors; predicates come from a versioned catalogue (`cz-policy/catalogue.toml`) that says each predicate's stage and subject.

</option>

<option id="allow-and-deny" outcome="rejected">

Allow rules with precedence. Breaks restrict-only and needs a priority semantics the Lean model would have to carry.

</option>

<option id="embedded-datalog" outcome="rejected">

Arbitrary Datalog in policy. Not expressible in the Lean model within M1 (adr:0005 risk).

</option>

## Facts are computed before decide and passed in State.facts

The model stays pure; the core evaluates each predicate the compiled policy uses, for the subject it names, from the envelope (stage 1) or the verified payload (stage 2).

- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="precomputed-facts" outcome="chosen">

Predicates are Rust functions with a fixed signature; failure refuses with `predicate-error` (fail closed).

</option>

<option id="lazy-in-model" outcome="rejected">

Let the model call back into predicates. Not first-order, not serializable to the oracle case format.

</option>

## Policy version in force is the one current at m.at

Versioning by supersede in tiramemsu gives transaction-time history; the version for a message is an `as_of(m.at)` lookup, never wall-clock.

- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="as-of-node-time" outcome="chosen">

`as_of(m.at)`; no re-evaluation of admitted records.

</option>

<option id="re-evaluate-on-change" outcome="rejected">

Re-run admitted records under a new policy. Would retract history, violating never-forget, and make policy edits retroactive.

</option>

## Stage 1 runs on the relay before decryption (M2); stages 2–3 in the core (M1)

Rate, size, quota and block list need only the envelope and node time; they run in the relay host for `custody: owner` traffic and in the core for direct traffic.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[constraints#TSP wire protocol]]

<option id="split-by-stage" outcome="chosen">

Same compiled policy; the relay evaluates only `envelope` rules (`Policy.wf` guarantees they are envelope-observable).

</option>

<option id="relay-separate-policy" outcome="rejected">

A relay-only policy format. Two languages and two compilers for one owner's intent.

</option>

## Rate windows are sliding, per sender, in node time

Counts come from receipts in the owner file (relay system file for relay-evaluated rules), so they survive restarts.

- motivated_by:: [[decisions#Receipts and blobs]]

<option id="sliding-receipt-count" outcome="chosen">

Count receipts with `m.at - w < at ≤ m.at`.

</option>

<option id="token-bucket-in-memory" outcome="rejected">

In-memory token buckets. Lost on restart and not reproducible in the oracle.

</option>

## Policy documents are JSON-LD

A policy is a JSON-LD document under the pinned context `urn:credenza:context:policy:v1`, JCS-canonical and owner-signed like protocols and grants, so it is projected and queryable as a graph. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Record plus projection]]

## Relationship and delegation settings default closed

The empty policy compiles to `mode ownerApproved`, `nodeMayAccept false`, `cooldown` 24 h of node time and `maxDepth 3`; the owner relaxes them explicitly. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]

<option id="closed-defaults" outcome="chosen">

A stranger waits for the owner, and chains stop at owner → agent → sub-agent → one more.

</option>

<option id="open-defaults" outcome="rejected">

`auto` acceptance and depth 5. That suits a public inbox, not a personal store.

</option>

## Built on m1-storage-ingest

Protocols, grants and policies are records, so they are written through `ingest` like any other message.

Their compiled forms replace the `CompiledInputs` test builders of `m1-storage-ingest` (its D18): `cz-protocol`, `cz-grants` and `cz-policy` implement `CompiledInputs` over the owner store. The built-in system protocols are installed when a store is created.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}
- motivated_by:: [[decisions#Single enforcement path]]

## No new oracle kind for Policy.wf

The M0 `decide` kind already returns `wf` beside each decision, so the Rust `wf` is compared with Lean's `Policy.wf` on every compiled policy through `decide`. The product-spec plan for a separate `policy-wf` kind is dropped.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="wf-through-decide" outcome="chosen">

No new case format or registry entry, and every compiled policy is checked against Lean anyway.

</option>

<option id="policy-wf-kind" outcome="rejected">

A dedicated `policy-wf` kind. It would duplicate what `decide` already reports.

</option>

## Built-in contexts pinned with the release

`urn:credenza:context:grants:v1`, `urn:credenza:context:policy:v1` and the protocol-document context are compiled into the built-in pin manifest of `cz-jsonld` (`[[openspec:pinned-jsonld#Contexts are pinned by hash]]`). They are never fetched, and a new version is a new URN with a new pin.

- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}

## Stage-1 envelope rules wait for TSP

The envelope-stage policy requirements ("Rate limits use node-time windows" and "Size, quota and block list at the envelope") stay in `product-spec` for `m2-relay-relationships`, because the envelope exists only once TSP arrives.

This change compiles envelope rules ("Envelope rules must be envelope-observable") but nothing evaluates them before M2.

- motivated_by:: [[decisions#TSP only]]
