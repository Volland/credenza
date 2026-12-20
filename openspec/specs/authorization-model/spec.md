# authorization-model Specification

## Purpose

Defines the admission decision of Credenza — whether a message is admitted, under which witness, or refused at which stage and rule — together with custody routing and the grantee view. It is the critical path: specified as an executable Lean model with proven invariants, refined by Rust and checked by the differential oracle.

The guarantees hold for the inputs as the node supplies them. The node sets `Message.at` to its own receive time (node time, never a client timestamp), `Message.sealedTo` from the TSP envelope, `Message.authorSigOk` from verifying the author's composite signature at ingest (adr:0013), and `Grant.proofOk` from verifying the grant's proof at ingest. Signatures are verified at ingest only, never at read. Predicate results enter as `State.facts`; the decision is correct given correct facts, and M1 specifies how facts are computed.

## Requirements

### Requirement: Relationship required before admission
`decide` SHALL refuse a message whose sender is not the owner and is not among the state's relationships with stage `envelope` and rule `relationship-required`, before evaluating any other rule, protocol or grant.

#### Scenario: Stranger writes to a path anyone may create
- **WHEN** a sender with no relationship sends a `create` to a path whose action rules include `{who: anyone, can: [create]}`
- **THEN** the decision is `refuse envelope "relationship-required"`

#### Scenario: Owner needs no relationship
- **WHEN** the owner sends a signed `create` to a known protocol path and no policy rule denies
- **THEN** the decision is `admit owner`

#### Scenario: Machine-checked stranger refusal
- **WHEN** the proofs library builds
- **THEN** `stranger_refused` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential stranger refusal
- **WHEN** the oracle runs generated cases whose sender has no relationship
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Envelope rules see only the envelope
A policy SHALL be well formed (`Policy.wf`) only if every rule of stage `envelope` uses conditions built from `always`, `senderIn`, `fact` about the sender, `not`, `and` and `or`; for a well-formed policy, the envelope outcome of a message SHALL depend only on its sender and the state, never on its protocol, path, action or author.

#### Scenario: Plaintext condition at the envelope
- **WHEN** a policy has an envelope rule whose condition is `protocolIs h`
- **THEN** `Policy.wf` is false for that policy

#### Scenario: Same sender, different plaintext
- **WHEN** two messages from the same sender differ only in protocol, path, action and author, under a well-formed policy
- **THEN** both get the same envelope outcome

#### Scenario: Machine-checked envelope observability
- **WHEN** the proofs library builds
- **THEN** `envelope_observable` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential envelope observability
- **WHEN** the oracle runs generated pairs of messages that share a sender under well-formed policies
- **THEN** Rust and the Lean model agree on every decision and on `Policy.wf`

### Requirement: Envelope policy is evaluated first
After the relationship check, `decide` SHALL evaluate the policy rules of stage `envelope` in list order and refuse with stage `envelope` and the id of the first rule whose condition holds, before checking the author signature, author binding, protocol or witness.

#### Scenario: Blocked sender with a valid grant
- **WHEN** an envelope rule `block-1` denies `senderIn [bob]` and bob sends a message covered by a valid grant
- **THEN** the decision is `refuse envelope "block-1"`

#### Scenario: Two denying rules
- **WHEN** envelope rules `quota` and `block-1`, in that order, both deny a message
- **THEN** the decision is `refuse envelope "quota"`

#### Scenario: Machine-checked envelope precedence
- **WHEN** the proofs library builds
- **THEN** `envelope_first_rule` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential envelope precedence
- **WHEN** the oracle runs generated cases with at least two denying envelope rules
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Author signature verified
When the envelope checks pass, `decide` SHALL refuse a message whose `authorSigOk` is false with stage `admission` and rule `author-signature`, before author binding; no admission SHALL rest on a message with an unverified author signature or on a grant whose `proofOk` is false.

#### Scenario: Forged author
- **WHEN** carol sends a message naming bob as author and its composite signature did not verify at ingest
- **THEN** the decision is `refuse admission "author-signature"`

#### Scenario: Unverified grant in the chain
- **WHEN** a message relies on a chain whose middle grant has `proofOk = false` and no other witness applies
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Machine-checked authenticated admission
- **WHEN** the proofs library builds
- **THEN** `sig_refused` and `admit_authenticated` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential authenticated admission
- **WHEN** the oracle runs generated cases with random `authorSigOk` and `proofOk` flags
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Author bound to sender
`decide` SHALL admit a message only if, at the message's node time, its author is its sender, or the sender is the leaf grantee of a valid owner-rooted delegation chain with action `process` covering the message's protocol and path (`OwnerDelegationRelay`), or the author issued the sender a valid relay grant (`AuthorRelayGrant`, adr:0019); otherwise it SHALL refuse with stage `admission` and rule `author-binding`.

#### Scenario: Forwarded message without a relay grant
- **WHEN** carol forwards a message authored by bob and holds neither an owner delegation with `process` nor a relay grant from bob
- **THEN** the decision is `refuse admission "author-binding"`

#### Scenario: Node forwards under the owner delegation
- **WHEN** the node VID forwards a message authored by bob and holds an owner-rooted delegation with action `process` on that protocol
- **THEN** author binding passes and evaluation continues

#### Scenario: Agent forwards under the author's relay grant
- **WHEN** bob's agent forwards a message authored by bob and the state holds a valid relay grant from bob to the agent with action `process` on that protocol
- **THEN** author binding passes and evaluation continues

#### Scenario: Relay grant issued by someone else
- **WHEN** the relay grant presented for bob's message was issued by carol
- **THEN** the decision is `refuse admission "author-binding"`

#### Scenario: Machine-checked author binding
- **WHEN** the proofs library builds
- **THEN** `author_bound` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential author binding
- **WHEN** the oracle runs generated cases with author different from sender, with and without owner delegations and relay grants
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Relay grants are single-link
A grant SHALL satisfy `AuthorRelayGrant` for a message only if it has kind `relay`, is issued by the message's author to its sender, has no parent and depth 0, has `process` among its actions with the message's protocol and path in scope, has a verified proof, and its window contains the message's node time with no revocation of it at or before that time.

#### Scenario: Relay grant with a parent
- **WHEN** an author relay grant names a parent grant
- **THEN** it does not satisfy `AuthorRelayGrant` and a forwarded message relying on it is refused with `author-binding`

#### Scenario: Revoked relay grant
- **WHEN** bob's relay grant to his agent is revoked at node time 50 and the agent forwards bob's message at node time 60
- **THEN** the decision is `refuse admission "author-binding"`

#### Scenario: Machine-checked relay grant validity
- **WHEN** the proofs library builds
- **THEN** `author_relay_iff` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential relay grant validity
- **WHEN** the oracle runs generated relay grants with random parents, depths, actions, windows, proof flags and revocation times
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Unknown protocol or path is refused
When the envelope, author-signature and author-binding checks pass, `decide` SHALL refuse a message whose protocol hash is not installed with rule `unknown-protocol`, and one whose path has no type rule in that protocol with rule `unknown-path`, both at stage `admission`.

#### Scenario: Protocol hash of an older version
- **WHEN** a message names a protocol URI's previous hash that is no longer installed
- **THEN** the decision is `refuse admission "unknown-protocol"`

#### Scenario: Undeclared path
- **WHEN** a message names an installed protocol and a path with no type rule in it
- **THEN** the decision is `refuse admission "unknown-path"`

#### Scenario: Machine-checked unknown protocol and path
- **WHEN** the proofs library builds
- **THEN** `unknown_protocol_refused` and `unknown_path_refused` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential unknown protocol and path
- **WHEN** the oracle runs generated cases naming uninstalled hashes and undeclared paths
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Protocol action rules match
An action rule SHALL match a message when its action is in `can` and `who` holds for the author: `anyone` always; `author anc` if the author wrote the ancestor at path `anc`; `recipient anc` if the author is that ancestor's recipient; `role path` if the author is the recipient of a record at `path` in the protocol. Ancestors SHALL be found by following `parent` links at most as many times as the message path has segments.

#### Scenario: Reply by the thread's recipient
- **WHEN** a type rule at `thread/reply` allows `{who: recipient [thread], can: [create]}` and the recipient of the parent `thread` record creates a reply
- **THEN** the decision is `admit (protocolAction ["thread","reply"] 0)`

#### Scenario: Reply by someone else
- **WHEN** a sender with a relationship who is neither the owner nor the thread's recipient creates the same reply without a grant
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Machine-checked action rule semantics
- **WHEN** the proofs library builds
- **THEN** `action_rule_sound` and `who_author_iff` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential action rules
- **WHEN** the oracle runs generated cases over every `who` form, with parent chains of random depth including missing and cyclic parents
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Admission carries a sound witness
Every `admit` SHALL carry the first applicable witness in the order `owner` (the author is the owner), `protocolAction` (the least index of a matching action rule), `grantChain` (only the chain resolved from the message's grant reference), and the witness SHALL justify the message: its action, path, protocol and node time are covered by it. A grant of kind `relay` SHALL never appear in a witness.

#### Scenario: Protocol rule before grant
- **WHEN** a message is allowed by action rules at indexes 2 and 4 and by its referenced grant
- **THEN** the decision is `admit (protocolAction path 2)`

#### Scenario: No authority
- **WHEN** no action rule matches and the message references no grant
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Relay grant used as authority
- **WHEN** a message's grant reference names a relay grant from its author
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Machine-checked witness soundness
- **WHEN** the proofs library builds
- **THEN** `admit_sound`, `witness_priority` and `relay_grant_no_authority` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential witness choice
- **WHEN** the oracle runs generated cases where several witnesses apply
- **THEN** Rust and the Lean model agree on every decision including the witness

### Requirement: Grant chains attenuate
A grant chain SHALL be valid only if every link has kind `delegation` and a verified proof, its root issuer is the owner, each link's issuer is its parent's grantee, and each link's scope is within its parent's: same protocol, path extending the parent's, actions a subset, window inside, a strictly smaller delegation depth, `history` only if the parent has it, and condition and filter each containing every conjunct of the parent's.

#### Scenario: Widened child scope
- **WHEN** a child grant adds action `delete` that its parent lacks
- **THEN** the chain is invalid and a message relying on it is refused with `no-authority`

#### Scenario: Dropped condition
- **WHEN** a parent's condition is `fact "kyc" author` and its child's condition is `always`
- **THEN** the chain is invalid

#### Scenario: Root not issued by owner
- **WHEN** the root of a chain is issued by a VID other than the owner
- **THEN** the chain is invalid

#### Scenario: Broken issuer link
- **WHEN** a child grant's issuer is not its parent's grantee
- **THEN** the chain is invalid

#### Scenario: History widened by a child
- **WHEN** a child grant has `history = true` and its parent has `history = false`
- **THEN** the chain is invalid and no record is visible through the child grant

#### Scenario: Machine-checked attenuation
- **WHEN** the proofs library builds
- **THEN** `within_trans`, `chain_within_root`, `chain_root_owner`, `chain_links_issuer`, `cond_within_sound` and `filter_within_sound` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential chain validity
- **WHEN** the oracle runs generated chains with random widenings, dropped conjuncts and broken issuer links at random links
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Grant conditions and filters restrict
An admission under a grant chain SHALL require every link's condition to hold for the message, evaluated with the message's sender and author and the state's facts, and every link's filter to match the message's protocol, path, author and recipient.

#### Scenario: Condition not met
- **WHEN** the leaf grant's condition is `fact "kyc" author` and the facts hold no `("kyc", author)`
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Filter excludes the recipient
- **WHEN** the leaf grant's filter is `recipientIn [alice]` and the message's recipient is bob
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Machine-checked grant restrictions
- **WHEN** the proofs library builds
- **THEN** `grant_condition_holds` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential grant restrictions
- **WHEN** the oracle runs generated chains with random conditions, filters and facts
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Delegation depth is bounded
Chain resolution SHALL follow parent links at most `maxDepth + 1` times and SHALL treat a longer or cyclic chain as invalid.

#### Scenario: Cyclic parent links
- **WHEN** two grants name each other as parent
- **THEN** resolution stops within the fuel and the chain is invalid

#### Scenario: Machine-checked depth bound
- **WHEN** the proofs library builds
- **THEN** `chain_depth_bound` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential depth bound
- **WHEN** the oracle runs generated chains longer than `maxDepth + 1` and cyclic chains
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Grant validity is judged at node time
A grant chain SHALL authorize a message only if the message's node time `at` lies in every link's window `[start, stop)`; `at` is the node's receive time and SHALL never be taken from a client-supplied timestamp.

#### Scenario: Expired grant
- **WHEN** a message's node time equals the leaf grant's window stop
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Grant not yet valid
- **WHEN** a message's node time is before the leaf grant's window start
- **THEN** the decision is `refuse admission "no-authority"`

#### Scenario: Machine-checked window
- **WHEN** the proofs library builds
- **THEN** `chain_window` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential window
- **WHEN** the oracle runs generated cases with message times at, before and after window boundaries
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Revocation cascades
A revocation SHALL be recorded with the node time `tr` at which it was recorded; a chain SHALL be invalid for a message with node time `at ≥ tr` when any of its links is revoked, a revocation recorded after a message's node time SHALL not change that message's decision, and recording a revocation SHALL never turn a refusal into an admission.

#### Scenario: Revoked middle link
- **WHEN** the middle grant of a three-link chain is revoked at node time 50 and a message at node time 60 relies on the leaf
- **THEN** the message is refused with `no-authority`

#### Scenario: Write before revocation
- **WHEN** a message at node time 40 was admitted under a chain whose middle grant is revoked at node time 50
- **THEN** deciding the same message again after the revocation gives the same admission

#### Scenario: Machine-checked revocation
- **WHEN** the proofs library builds
- **THEN** `revoke_cascade`, `revoke_later_stable` and `revoke_no_new_admit` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential revocation
- **WHEN** the oracle runs each generated admitted case again with one random chain link revoked at a random node time before, at and after the message's
- **THEN** Rust and the Lean model agree on every decision

### Requirement: Policy only restricts
Adding policy rules SHALL never turn a refusal into an admission and SHALL never change the witness of an admission that still holds; formally, if every rule of `p` is in `q`, an admission under `q` is the same admission under `p`.

#### Scenario: Rule whose condition always holds
- **WHEN** a rule with condition `not (senderIn [])`, which holds for every message, is added at stage `admission` to a policy under which the message is refused for `no-authority`
- **THEN** the message is still refused for `no-authority`

#### Scenario: Added rule refuses an admission
- **WHEN** an admission rule whose condition holds is added to a policy under which the message is admitted
- **THEN** the message is refused with that rule's id, never admitted under another witness

#### Scenario: Machine-checked restrict-only
- **WHEN** the proofs library builds
- **THEN** `policy_restrict_only` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential restrict-only
- **WHEN** the oracle runs each generated case under its policy and under a random superset of it
- **THEN** Rust and the Lean model agree on both decisions

### Requirement: Refusals name stage and rule
Every refusal SHALL carry stage `envelope` or `admission`, never `post`, and the id of the rule that caused it: either the id of a policy rule of that stage, or one of the built-in pairs `(envelope, relationship-required)`, `(admission, author-signature)`, `(admission, author-binding)`, `(admission, unknown-protocol)`, `(admission, unknown-path)`, `(admission, no-authority)`.

#### Scenario: Admission policy refusal
- **WHEN** an admission rule `kyc-required` denies a message that a grant would otherwise admit
- **THEN** the decision is `refuse admission "kyc-required"`

#### Scenario: Post-stage rule never refuses
- **WHEN** a rule of stage `post` has a condition that holds for an admitted message
- **THEN** the message is still admitted

#### Scenario: Machine-checked closed refusal reasons
- **WHEN** the proofs library builds
- **THEN** `refusal_reason_closed` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential refusal reasons
- **WHEN** the oracle runs a generated batch
- **THEN** every built-in refusal reason occurs at least once and Rust and the Lean model agree on every decision

### Requirement: Relay never projects owner-custody messages
`route` on host `relay` SHALL return `receiptOnly` or an `envelope` refusal, and never `projected`, for a message sealed to the owner VID, deciding from the envelope alone, and for a message sealed to the node VID whose type rule has `custody: owner`. On host `core`, `route` SHALL return the decision of `decide`.

#### Scenario: Message sealed to the owner
- **WHEN** the relay routes a message sealed to the owner VID from a known relationship
- **THEN** the outcome is `receiptOnly`, whatever protocol and path the plaintext names

#### Scenario: Owner-custody path sealed to the node
- **WHEN** the relay routes a message sealed to the node VID whose path has `custody: owner`
- **THEN** the outcome is `receiptOnly`

#### Scenario: Node-custody message at the relay
- **WHEN** the relay routes an admissible message sealed to the node VID for a `node`-custody path
- **THEN** the outcome is `projected` with the same witness `decide` gives

#### Scenario: Machine-checked custody
- **WHEN** the proofs library builds
- **THEN** `relay_owner_custody` and `route_core_is_decide` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential custody routing
- **WHEN** the oracle runs generated `route` cases on both hosts with both `sealedTo` values
- **THEN** Rust and the Lean model agree on every outcome

### Requirement: Grantee view is clipped to grant start
`visible g r t` SHALL be true only if, at query node time `t`: `g` has kind `delegation`; its chain is valid with no link revoked at or before `t`; `t` lies in every link's window; `read` is among its actions; the record is in its protocol and under its path; every link's filter matches the record and every link's condition holds for the grantee; and the record's `addedAt` is at or after the grant's window start unless the scope has `history = true`.

#### Scenario: Record older than the grant
- **WHEN** a record was added at node time 10 and the grant's window starts at 20 without history
- **THEN** the record is not visible

#### Scenario: History grant
- **WHEN** the same grant and its parent both have `history = true`
- **THEN** the record is visible

#### Scenario: Revoked parent
- **WHEN** the parent of the grantee's grant is revoked at node time 30 and the query runs at node time 35
- **THEN** no record is visible through that grant

#### Scenario: Expired grant
- **WHEN** the query node time is at or after the grant's window stop
- **THEN** no record is visible through that grant

#### Scenario: Grant without read
- **WHEN** the grant's actions are `[create]`
- **THEN** no record is visible through that grant

#### Scenario: Machine-checked view clipping
- **WHEN** the proofs library builds
- **THEN** `view_clipped`, `view_chain_revoked`, `view_expired`, `view_needs_read` and `view_filter` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential view
- **WHEN** the oracle runs generated `visible` cases with random revocation times, windows, actions and filters
- **THEN** Rust and the Lean model agree on every result
