# policy-records Specification

## Purpose

Defines the owner's policy record: a deny-only JSON-LD document over a closed predicate catalogue, compiled into the model policy, with the version in force being the one current at a message's node time, facts computed before the decision, and post-admission effects that never refuse.

## Requirements

### Requirement: Policy is an owner-signed record
An owner's policy SHALL be a JSON-LD document under the pinned context `urn:credenza:context:policy:v1`, stored as a record under the built-in protocol `credenza:policy` at path `policy`, authored and composite-signed by the owner VID; a policy message from any other author SHALL be refused at stage `admission` with rule `policy-owner-only`. Each owner file SHALL have at most one current policy record. Milestone: M1.

#### Scenario: Owner installs a policy
- **WHEN** the owner writes a policy record with two envelope rules and one admission rule
- **THEN** the record is stored, compiled, and becomes the policy `decide` uses for later messages

#### Scenario: Agent writes a policy
- **WHEN** an agent holding a grant on `credenza:policy` writes a policy record
- **THEN** it is refused with rule `policy-owner-only`, because policy is owner-only regardless of grants

### Requirement: Policy versions supersede and are judged at node time
A new policy record SHALL supersede the previous one; superseded versions SHALL stay in the store. The policy applied to a message SHALL be the version current at the message's node time `m.at`, and a version recorded at node time `tv` SHALL apply exactly to messages with `m.at ≥ tv` until the next version. Admitted records SHALL never be re-evaluated under a newer version. Milestone: M1.

#### Scenario: Version boundary
- **WHEN** version 1 is recorded at node time 100 and version 2 at node time 200
- **THEN** a message with `m.at` 199 is decided under version 1 and one with `m.at` 200 under version 2

#### Scenario: No retroactive effect
- **WHEN** version 2 adds a rule that would refuse record `r` admitted at node time 150
- **THEN** `r` stays current and unflagged

#### Scenario: History
- **WHEN** the owner asks which policy was in force at node time 150
- **THEN** the answer is version 1, read from the superseded record

### Requirement: Policy compiles to the model policy
The policy compiler SHALL turn a policy record into one M0 `Policy` value: rules in document order, each with a unique `id`, a `stage` and a `deny` condition in the closed `Cond` language over named predicates from the catalogue. Unknown predicates, duplicate ids or unknown stages SHALL fail with `PolicyCompileError { rule, reason }`, and the record SHALL be refused with rule `policy-invalid`. Milestone: M1.

#### Scenario: Compiled form in the oracle
- **WHEN** a policy record is compiled and its `Policy` is written in the oracle case format
- **THEN** `cz-oracle` kind `decide` accepts it, and Rust and Lean agree on every corpus message decided under it

#### Scenario: Duplicate rule id
- **WHEN** two rules both have id `no-strangers`
- **THEN** compilation fails with `PolicyCompileError { rule: "no-strangers", reason: "duplicate-id" }` and the previous policy stays current

#### Scenario: Unknown predicate
- **WHEN** a rule uses the predicate `is-friendly`
- **THEN** compilation fails with reason `unknown-predicate`

### Requirement: Envelope rules must be envelope-observable
The compiler SHALL reject a policy that is not `Policy.wf`: every `envelope` rule's condition SHALL use only `always`, `senderIn`, `fact _ .sender` with an envelope predicate, `not`, `and` and `or`. A violation SHALL fail with `PolicyCompileError { rule, reason: "not-envelope-observable" }`. Milestone: M1.

#### Scenario: Protocol test at the envelope
- **WHEN** an envelope rule's condition is `protocolIs h`
- **THEN** compilation fails with reason `not-envelope-observable`, because the protocol is inside the sealed payload (`[[openspec:authorization-model#Envelope rules see only the envelope]]`)

#### Scenario: Payload predicate at the envelope
- **WHEN** an envelope rule uses `fact "issuer-untrusted" author`
- **THEN** compilation fails with reason `not-envelope-observable`

### Requirement: Policy has no allow rules
The policy language SHALL contain only deny rules, so that adding a rule can only turn admissions into refusals; a policy document containing an `allow`, `grant` or `override` construct SHALL fail compilation with reason `allow-not-supported`. Milestone: M1.

#### Scenario: Attempted allow
- **WHEN** a policy contains `{ "allow": { "senderIn": ["did:peer:2.x"] } }`
- **THEN** compilation fails with reason `allow-not-supported`

#### Scenario: Monotone in rules
- **WHEN** the oracle compares decisions under a policy and under that policy plus one compiled rule
- **THEN** no message admitted under the larger policy was refused under the smaller one (`[[openspec:authorization-model#Policy only restricts]]`)

### Requirement: Named predicates are computed by the core
Facts used by rules SHALL come from a closed, versioned predicate catalogue evaluated by the core before `decide`, deterministically from the envelope (envelope predicates) or from the message and its verified payload (admission predicates), and passed as `State.facts`. A predicate that cannot be evaluated SHALL refuse the message with the rule id that uses it and reason `predicate-error`. Milestone: M1.

#### Scenario: Catalogue
- **WHEN** the catalogue is listed
- **THEN** it contains at least the envelope predicates `blocked`, `rate-exceeded`, `size-exceeded`, `quota-exceeded` and the admission predicates `issuer-untrusted`, `no-presented-vc`, `proof-below-postQuantum`, `proof-below-hybrid`

#### Scenario: Fail closed
- **WHEN** `issuer-untrusted` cannot be evaluated because the credential's issuer DID does not resolve
- **THEN** the message is refused at stage `admission` with the id of the rule that uses `issuer-untrusted` and reason `predicate-error`

### Requirement: Admission rules see the verified payload
Admission rules SHALL run after the witness is found, using admission predicates over the verified message and payload, including trusted issuers (`issuer-untrusted`), a required presented credential from senders without a grant (`no-presented-vc`) and a minimum proof strength (`proof-below-postQuantum`, `proof-below-hybrid`, from the classification in `[[openspec:hybrid-signatures#Proof strength of inbound proofs]]`). Milestone: M1.

#### Scenario: Untrusted issuer
- **WHEN** the policy denies `fact "issuer-untrusted" author` for protocol `P` and a message carries a VC from an issuer outside the trusted list
- **THEN** it is refused at stage `admission` with that rule's id

#### Scenario: Classical credential under a hybrid floor
- **WHEN** the policy denies `fact "proof-below-hybrid" author` and a VC has only a classical proof
- **THEN** it is refused at stage `admission` with that rule's id

### Requirement: Every refusal is recorded
Every refusal at any stage SHALL write a receipt in the owner file with the stage, the rule id, the sender VID, the envelope's content hash, its size and the node time, in the same transaction as the decision. Receipts for envelope refusals SHALL contain no decrypted content, and policy SHALL not be able to suppress refusal receipts. Milestone: M1.

#### Scenario: Envelope refusal receipt
- **WHEN** a stranger's message is refused with `relationship-required`
- **THEN** a receipt holds stage `envelope`, rule `relationship-required`, the sender, hash, size and node time, and no payload field

#### Scenario: Receipt matches the decision
- **WHEN** the oracle replays the corpus through the core with receipts enabled
- **THEN** each refusal receipt's stage and rule equal the `Decision` from `decide` (`[[openspec:authorization-model#Refusals name stage and rule]]`)

### Requirement: Post-admission effects never refuse
`post`-stage rules SHALL run only after an admission commits and SHALL never change the decision; their effects are limited to retention overrides and content-free owner notifications. A failing effect SHALL be recorded as a receipt with reason `post-effect-failed` and SHALL not undo the admission. Forwarding of content SHALL not exist in v1. Milestone: M1.

#### Scenario: Notification failure
- **WHEN** a post rule sends a notification and the push service is unreachable
- **THEN** the record stays admitted and a receipt with reason `post-effect-failed` is written

#### Scenario: Forwarding rule
- **WHEN** a policy contains a `forward` effect
- **THEN** compilation fails with reason `unsupported-effect`

### Requirement: Retention overrides only shorten
A `post`-stage retention override SHALL only shorten the protocol's retention (`forever` → `ttl` or `until-ack`, or a smaller TTL) for matching records; an override that would lengthen it SHALL fail compilation with reason `retention-lengthened`. Milestone: M1.

#### Scenario: Shorter TTL
- **WHEN** a protocol has `retention: ttl 30d` and the policy overrides it to `ttl 7d` for sender `X`
- **THEN** records from `X` are shredded after 7 days of node time

#### Scenario: Longer TTL
- **WHEN** the override sets `ttl 90d` on a `ttl 30d` protocol
- **THEN** compilation fails with reason `retention-lengthened`

### Requirement: Policy sets relationship and delegation settings
The compiled policy SHALL carry `mode` (`auto`, `vpGated <predicate>` or `ownerApproved`), `nodeMayAccept`, `cooldown` and `maxDepth`, read at node time like its rules. Under the empty policy they SHALL be `ownerApproved`, `false`, 86 400 000 ms and 3. `nodeMayAccept` SHALL take effect only when the node delegation grant includes `process` on `credenza:relationships`. Milestone: M1.

#### Scenario: Defaults of the empty policy
- **WHEN** an owner file has no policy record
- **THEN** the compiled settings are `mode ownerApproved`, `nodeMayAccept false`, `cooldown 86400000` and `maxDepth 3`

#### Scenario: Chain deeper than the policy allows
- **WHEN** the policy sets `maxDepth 2` and a grant chain of depth 3 is presented
- **THEN** the chain is invalid, per `[[openspec:authorization-model#Delegation depth is bounded]]`

### Requirement: Absent policy is the empty policy
An owner file without a policy record SHALL be decided under the empty `Policy`; the relationship requirement and the relay operator's quota SHALL still apply, because they are not policy rules. Milestone: M1.

#### Scenario: Fresh owner
- **WHEN** a new owner file has no policy record and a stranger writes
- **THEN** the message is refused with `relationship-required`

#### Scenario: Fresh owner, related sender
- **WHEN** a sender with an accepted relationship writes under a protocol action that allows it
- **THEN** the message is admitted with no policy refusal

### Requirement: Rate limits use node-time windows
An envelope rate limit SHALL count, per sender VID, the messages received in the sliding window `(m.at − w, m.at]` of node time, with `w` and the maximum count set in the rule; the fact `rate-exceeded` SHALL hold for the sender when the count, including this message, exceeds the maximum. Client-supplied times SHALL never enter the count. Milestone: M2.

#### Scenario: Limit reached
- **WHEN** the rule allows 10 messages per 60000 ms and a sender's 11th message arrives 59999 ms after its first
- **THEN** it is refused at stage `envelope` with the rule's id

#### Scenario: Window slides
- **WHEN** the same sender's next message arrives 60001 ms after its first
- **THEN** the first message is outside the window and the message passes the rate rule

#### Scenario: Backdated header
- **WHEN** a sender sets `dateCreated` an hour in the past on every message
- **THEN** the count uses node time only and the limit applies unchanged

### Requirement: Size, quota and block list at the envelope
Envelope rules SHALL be able to refuse by envelope size (`size-exceeded`, the TSP envelope's byte length against the rule's limit), by the owner file's size (`quota-exceeded`, bytes of blobs plus graph against the rule's limit, independent of the relay operator's quota) and by a block list of sender VIDs (`blocked`), all before any decryption. Milestone: M2.

#### Scenario: Oversized envelope
- **WHEN** the size rule's limit is 1048576 bytes and an envelope of 1048577 bytes arrives
- **THEN** it is refused at stage `envelope` with the rule's id and nothing is decrypted

#### Scenario: Blocked sender with relationship
- **WHEN** a sender with an accepted relationship is added to the block list
- **THEN** its next message is refused at stage `envelope` with the block rule's id
