# protocol-definitions Specification

## Purpose

Defines how an owner-signed protocol document becomes the types, actions, custody, retention, shapes and named predicates that ingest enforces: the document's identity is the hash of its canonical form, install is an ordinary owner-signed record, versions retire forward, and the system protocols are fixed by the release.

## Requirements

### Requirement: Protocol identity is URI plus hash
A protocol SHALL be identified by `{uri, hash}`, where `hash` is the multibase base58btc multihash sha2-256 of `JCS(document)` with its `proof` member removed. Two documents with the same URI and different hashes SHALL be different versions. Every message and record SHALL name the protocol hash it is written under, and the core SHALL never resolve a protocol by URI alone. Milestone: M1.

#### Scenario: Hash ignores the proof
- **WHEN** the same protocol document is signed twice, producing two different proofs
- **THEN** both copies have the same protocol hash

#### Scenario: Whitespace does not change identity
- **WHEN** a document is re-serialized with different key order and whitespace
- **THEN** its hash is unchanged

#### Scenario: Message naming only a URI
- **WHEN** a message names a protocol URI with no hash
- **THEN** it is refused with rule `malformed-message`

### Requirement: Protocols are owner-signed records
A protocol document SHALL be installed as a record of the built-in protocol `credenza:protocols`, signed with the owner's composite key. A protocol install from any author other than the owner VID SHALL be refused at stage `admission` with rule `install-not-owner`, including from agents and the node VID. Milestone: M1.

#### Scenario: Owner installs a protocol
- **WHEN** the owner installs protocol `https://example.org/chat` with a valid composite signature
- **THEN** a record of `credenza:protocols` exists and the protocol's hash appears in the store's installed protocols

#### Scenario: Agent tries to install
- **WHEN** an agent VID holding a write grant on `credenza:protocols` sends an install
- **THEN** it is refused with rule `install-not-owner`

### Requirement: Protocol documents are validated at install
At install the core SHALL reject, with error `InvalidProtocol { pointer, reason }`, a document that has unknown keywords, more than 256 types, a type path deeper than 8 segments, a `$actions` rule whose `of` is not an ancestor path of its type, a type without `dataFormats` (its allowed media types), a type `contexts` entry (URL → content hash) or any other `@context` that is not pinned, or a size over 256 KiB. A rejected document SHALL not be installed. Milestone: M1.

#### Scenario: Action rule names a non-ancestor
- **WHEN** type `thread/reply` has the rule `{who: author, of: "profile", can: [create]}`
- **THEN** install fails with `InvalidProtocol` whose pointer is that rule

#### Scenario: Unknown keyword
- **WHEN** a type carries the keyword `$admin`
- **THEN** install fails with `InvalidProtocol` naming `$admin`

#### Scenario: Type without data formats
- **WHEN** type `post` declares no `dataFormats`
- **THEN** install fails with `InvalidProtocol` whose pointer is `post`

### Requirement: Structure and actions follow DWN semantics
A protocol's `structure` SHALL be a tree of types, each with `$actions` rules of the form `{who: anyone | author | recipient, of?: path, role?: path, can: [actions]}` over the actions `create`, `read`, `update`, `delete`, `query`, `subscribe` and `process`. The rules SHALL mean exactly the M0 `Who` and `ActionRule` semantics of `[[openspec:authorization-model#Protocol action rules match]]`. Milestone: M1.

#### Scenario: Author of the thread may reply
- **WHEN** type `thread/reply` has `{who: author, of: "thread", can: [create]}` and the author of thread T writes a reply under T
- **THEN** it is admitted with witness `protocolAction ["thread", "reply"] 0`

#### Scenario: Recipient role
- **WHEN** a type has `{role: "thread/participant", can: [read]}` and Bob is the recipient of a participant record
- **THEN** Bob's read is admitted under that rule

### Requirement: Compilation to the Lean protocol model
The core SHALL compile each installed document into a `Credenza.Authz.Protocol` value in the oracle JSON format, deterministically (the same document always gives JCS-identical output), and SHALL store the compiled form as a layer of the protocol record. `decide` and `route` SHALL use only compiled forms. Milestone: M1.

#### Scenario: Deterministic compilation
- **WHEN** the same document is compiled 100 times, including on wasm32
- **THEN** every output is JCS-identical

#### Scenario: Compiled protocols in the oracle
- **WHEN** the oracle runs kind `decide` cases whose protocols come from compiling the protocol-definitions fixture corpus
- **THEN** Rust and the Lean model agree on every decision, as `[[openspec:differential-oracle#Results compared canonically]]` requires

### Requirement: Custody is declared per type
Each type SHALL declare `custody: node | owner`, defaulting to `owner` when absent. A `node` type SHALL be admitted on the relay only when the owner's node delegation grant covers the protocol and the type's path with `process`; otherwise a message for it SHALL be routed as `owner` custody. Changing a type from `owner` to `node` SHALL fail install with `custody-downgrade` unless the install lists it in `allowCustodyChange`. Milestone: M1.

#### Scenario: Default custody
- **WHEN** a type omits `custody`
- **THEN** its compiled type rule has `custody: owner`

#### Scenario: Custody downgrade without override
- **WHEN** a superseding version changes type `notes` from `custody: owner` to `custody: node` and its install does not list `notes` in `allowCustodyChange`
- **THEN** install fails with `InvalidProtocol { reason: "custody-downgrade" }` and the old version stays current

#### Scenario: Node type without delegation
- **WHEN** a type declares `custody: node` and the node delegation grant does not cover its path
- **THEN** the relay stores only a receipt for messages of that type and routes them to the owner

### Requirement: Retention is declared per type
Each type SHALL declare `retention: forever | {ttl: <ISO 8601 duration>} | until-ack`, defaulting to `forever`. A `ttl` SHALL be at least `PT1M` and at most `P100Y`, measured in node time from `receivedAt`. `until-ack` SHALL be accepted only on types whose `$actions` allow `create` by a party other than the owner. Violations SHALL fail install with `InvalidProtocol`. Milestone: M1.

#### Scenario: TTL too short
- **WHEN** a type declares `ttl: PT10S`
- **THEN** install fails with `InvalidProtocol` naming the retention

#### Scenario: Until-ack on an owner-only type
- **WHEN** a type that only the owner may create declares `until-ack`
- **THEN** install fails with `InvalidProtocol`

### Requirement: Open inboxes still need a relationship
A type MAY declare `inbox: open`, which compiles to an action rule `{who: anyone, can: [create]}`. It SHALL never admit a sender without a TSP relationship: such a sender SHALL still be refused with `relationship-required` per `[[openspec:authorization-model#Relationship required before admission]]`. Milestone: M1.

#### Scenario: Stranger writes to an open inbox
- **WHEN** a sender with no relationship creates a record of an `inbox: open` type
- **THEN** it is refused at stage `envelope` with rule `relationship-required`

#### Scenario: Related party writes to an open inbox
- **WHEN** a sender with an accepted relationship does the same
- **THEN** it is admitted with a `protocolAction` witness

### Requirement: Request and response pairs
A type MAY declare `response: {path, ttl}`, naming a child type as its reply and a reply deadline (ISO 8601, `PT1S` to `P30D`). A reply SHALL be a child record of the request. When the deadline passes in node time with no admitted reply, the core SHALL write a `timedOut` statement on the request; a later reply SHALL be refused with `(admission, "reply-after-timeout")` (mailbox: "Late and unmatched replies are refused"). Milestone: M1.

#### Scenario: Reply in time
- **WHEN** a request with `ttl: PT1H` gets a reply 10 minutes later in node time
- **THEN** the reply is a child of the request and no `timedOut` is written

#### Scenario: Deadline passes
- **WHEN** no reply is admitted within the hour
- **THEN** the request carries `timedOut` with the deadline's node time

#### Scenario: Late reply
- **WHEN** a reply arrives after `timedOut`
- **THEN** it is refused with `(admission, "reply-after-timeout")` and a refusal receipt is written

### Requirement: Shapes use a closed SHACL subset
A type MAY declare shapes using only `sh:targetClass`, `sh:property`, `sh:path` (a single IRI), `sh:minCount`, `sh:maxCount`, `sh:datatype`, `sh:class`, `sh:nodeKind`, `sh:in`, `sh:minLength` and `sh:maxLength`. Install SHALL fail with `UnsupportedShape` on any other feature. At ingest, a projected graph that violates a shape SHALL be refused with rule `shape-violation` and the shape's id. Milestone: M1.

#### Scenario: Missing required property
- **WHEN** a shape requires `schema:name` with `sh:minCount 1` and a credential lacks it
- **THEN** it is refused with rule `shape-violation` naming the shape

#### Scenario: Regex feature
- **WHEN** a protocol's shape uses `sh:pattern`
- **THEN** install fails with `UnsupportedShape` naming `sh:pattern`

#### Scenario: Validation is bounded
- **WHEN** a projected graph has 10,000 quads and the type has 20 shapes
- **THEN** validation finishes within the ingest budget or the message is refused with rule `shape-budget`

### Requirement: Named predicates are bounded queries
A protocol MAY declare named predicates, used by policy and grant conditions through `Cond.fact`: each SHALL be a non-recursive union of conjunctive patterns over the store's verified graphs, with at most 8 patterns. The core SHALL evaluate them into `State.facts` before `decide`, and install SHALL reject recursion or negation with `InvalidProtocol`. Milestone: M1.

#### Scenario: Trusted issuer predicate
- **WHEN** predicate `trustedIssuer` holds for author A because a verified credential names A as accredited
- **THEN** `State.facts` contains `("trustedIssuer", A)` when `decide` runs

#### Scenario: Recursive predicate
- **WHEN** a predicate refers to itself
- **THEN** install fails with `InvalidProtocol`

### Requirement: New versions apply to new messages only
Installing a version whose document declares `supersedes: <hash>` SHALL retire the older hash for new writes: messages naming a retired hash SHALL be refused with rule `protocol-retired`. Records admitted under the older hash SHALL never be re-validated or changed, and reads of them SHALL continue under the version they were admitted with. Milestone: M1.

#### Scenario: Old records are kept
- **WHEN** version 2 supersedes version 1, which admitted 40 records
- **THEN** those 40 records keep `admittedUnder` version 1's hash and none is re-validated

#### Scenario: Write under the retired version
- **WHEN** a message names version 1's hash after version 2 is installed
- **THEN** it is refused with rule `protocol-retired`

### Requirement: System protocols are built in
The protocols `credenza:protocols`, `credenza:grants`, `credenza:policy`, `credenza:relationships` and `credenza:did` SHALL be built in with hashes fixed per release, `custody: node`, and owner-only `create`, `update` and `delete`. They SHALL not be uninstalled or superseded by an installed document; an attempt SHALL fail with `InvalidProtocol`. Milestone: M1.

#### Scenario: Built-ins exist in a new store
- **WHEN** a store is created
- **THEN** the five system protocols are installed with their release hashes

#### Scenario: Override attempt
- **WHEN** the owner installs a document with `supersedes` set to the hash of `credenza:grants`
- **THEN** install fails with `InvalidProtocol`

### Requirement: Named queries are declared with budgets
A protocol MAY declare named queries, each with an id, typed parameters, a query template over its own types' graphs and budgets (`maxRows` up to 10,000, `maxSteps` and `maxBindings`), all counted by the evaluator; no budget is measured in wall-clock time (record-queries: "Query budgets are deterministic"). Install SHALL fail with `InvalidProtocol` when a budget is missing or too large, or when the template reads outside the protocol's types. Milestone: M3.

#### Scenario: Budget missing
- **WHEN** a named query declares no `maxRows`
- **THEN** install fails with `InvalidProtocol`

#### Scenario: Query reads another protocol
- **WHEN** a template matches graphs of a type from another protocol
- **THEN** install fails with `InvalidProtocol` naming the template
