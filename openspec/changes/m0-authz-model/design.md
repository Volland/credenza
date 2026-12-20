# Design

## Context

See proposal.md (Why, Trust assumption). The binding decisions are ADRs 0002–0019, summarized in `tg.md/decisions.md`. This design builds the authorization decision twice (in Lean and in Rust) and ties the two together with a differential oracle. Layout, proof policy and CI come from `m0-toolchain`.

## Goals / Non-Goals

**Goals:**
- One executable decision function, `decide`, defined once in Lean and once in Rust over the same JSON vocabulary, with the security invariants proven about the Lean definition and agreement checked on generated cases.
- A vocabulary M1 can wrap with storage and parsing without changing its semantics: node time, timestamped revocation, envelope-only routing, verified-input flags, grant conditions and filters are all in it from the start.

**Non-Goals:**
- Modelling storage, time travel or tiramemsu semantics (that is `../lean-tiramemsu`'s job). The model takes records, revocations, relationships and predicate results as plain inputs.
- Modelling cryptography: verification results enter as `authorSigOk` and `proofOk`.
- Modelling Datalog predicates: their results enter as facts `(predicate, vid)`.

## Decisions

### D1. The Lean model (verified modules)

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[decisions#Relay grants]]

Vocabulary, kept first-order so it serializes to JSON one-to-one:

```lean
namespace Credenza.Authz
abbrev Vid := String
abbrev Hash := String
abbrev Time := Nat     -- node time: the node's receive time, increasing within one owner file

inductive Action | create | read | update | delete | query | subscribe | process
inductive Custody | node | owner
inductive Who
  | anyone                          -- any sender that passed the relationship check
  | author (anc : List String)      -- author of the ancestor record at protocol path `anc`
  | recipient (anc : List String)   -- recipient of that ancestor
  | role (path : List String)       -- recipient of some record at `path` in this protocol
structure ActionRule where who : Who; can : List Action
structure TypeRule where path : List String; custody : Custody; actions : List ActionRule
structure Protocol where hash : Hash; rules : List TypeRule

inductive Subject | sender | author
inductive Cond                      -- closed condition language (policy rules, grant conditions)
  | always | senderIn (vs : List Vid) | protocolIs (h : Hash) | actionIs (a : Action)
  | fact (pred : String) (who : Subject)
  | not (c : Cond) | and (a b : Cond) | or (a b : Cond)
inductive Filter                    -- closed record filter (grant filters)
  | any | authorIn (vs : List Vid) | recipientIn (vs : List Vid) | pathUnder (p : List String)
  | not (f : Filter) | and (a b : Filter) | or (a b : Filter)

structure Window where start : Time; stop : Option Time        -- [start, stop)
structure Scope where
  protocol : Hash; path : List String; actions : List Action
  window : Window; depth : Nat; history : Bool
  condition : Cond; filter : Filter                            -- `always` / `any` when absent
inductive GrantKind | delegation | relay                       -- relay: adr:0019
structure Grant where
  id : Hash; kind : GrantKind; issuer : Vid; grantee : Vid
  scope : Scope; parent : Option Hash
  proofOk : Bool                                               -- issuer's proof verified at ingest
structure Record where
  id : Hash; protocol : Hash; path : List String; author : Vid
  recipient : Option Vid; parent : Option Hash; addedAt : Time

structure Message where
  author : Vid; sender : Vid; sealedTo : Custody               -- from the TSP envelope
  protocol : Hash; path : List String; action : Action
  recipient : Option Vid; parent : Option Hash; grant : Option Hash
  at : Time                                                    -- node time, never a client timestamp
  authorSigOk : Bool                                           -- composite author signature, verified at ingest

inductive Stage | envelope | admission | post
structure Rule where id : String; stage : Stage; deny : Cond
abbrev Policy := List Rule

structure State where
  owner : Vid; protocols : List Protocol; grants : List Grant
  revoked : List (Hash × Time)          -- grant id, node time the revocation was recorded
  records : List Record; relationships : List Vid
  facts : List (String × Vid)           -- results of named predicates, computed by M1
  maxDepth : Nat

structure Ctx where sender : Vid; author : Vid; protocol : Hash; action : Action
structure View where protocol : Hash; path : List String; author : Vid; recipient : Option Vid

inductive Witness | owner | protocolAction (path : List String) (ix : Nat) | grantChain (ids : List Hash)
inductive Decision | admit (w : Witness) | refuse (stage : Stage) (rule : String)
inductive Host | relay | core
inductive Outcome | receiptOnly | projected (w : Witness) | refused (stage : Stage) (rule : String)
```

`Policy.wf p`: every `envelope` rule's condition is built from `always`, `senderIn`, `fact _ .sender`, `not`, `and`, `or` (the envelope-observable fragment). M1's policy compiler rejects a policy that is not well formed.

`decide : State → Policy → Message → Decision` evaluates in a fixed order; the first refusal wins:
1. **Relationship.** Sender is not the owner and not in `relationships` → `(envelope, "relationship-required")`.
2. **Envelope policy.** `envelope` rules in list order; the first whose condition holds → `(envelope, rule.id)`.
3. **Author signature.** `authorSigOk = false` → `(admission, "author-signature")`.
4. **Author binding.** `RelayOk s m` (below) or `(admission, "author-binding")`.
5. **Protocol and path.** Unknown hash → `(admission, "unknown-protocol")`; no type rule → `(admission, "unknown-path")`.
6. **Witness.** The first that applies: `owner` if `m.author = s.owner`; `protocolAction path ix` for the least `ix` whose action rule matches (`m.action ∈ can` and `who` holds); `grantChain ids` for the chain resolved from `m.grant` only, if `ChainValid`. Otherwise `(admission, "no-authority")`.
7. **Admission policy.** `admission` rules in list order; the first whose condition holds → `(admission, rule.id)`.
8. **Admit.** `admit w`. `post` rules never refuse.

`who` semantics: `ancestorAt s m anc` follows `m.parent` through `s.records` with fuel `m.path.length` and returns the first ancestor whose path is `anc`. `author anc` holds if that ancestor's author is `m.author`; `recipient anc` if its recipient is `some m.author`; `role path` if some record of the protocol at `path` has recipient `some m.author`.

**Chain validity** (`ChainValid s m c`), with resolution following `parent` links with fuel `maxDepth + 1`:
- every link has kind `delegation` and `proofOk = true`
- the root issuer is the owner; each child's issuer is its parent's grantee
- each child's scope is `within` its parent's: same protocol, path extends, actions ⊆, window inside, depth strictly smaller, `history` only if the parent's is set, `conjuncts parent.condition ⊆ conjuncts child.condition`, same for filters
- no link is revoked at or before `m.at`: `¬ ∃ (gid, tr) ∈ s.revoked, gid = link.id ∧ tr ≤ m.at`
- `m.at` lies in every link's window
- every link's condition holds for `ctxOf m` and every link's filter matches `viewOf m`
- the leaf grantee is `m.author`, and the message's protocol, path (prefix) and action are in the leaf scope.

**`RelayOk s m`** (adr:0019): `m.author = m.sender`, or
- *owner delegation*: some grant in `s.grants` with grantee `m.sender` resolves to a chain satisfying every validity rule above except "leaf grantee is the author", with `process` in the leaf actions and the message's protocol and path in its scope; or
- *author relay grant*: some grant in `s.grants` with kind `relay`, issuer `m.author`, grantee `m.sender`, no parent, depth 0, `process` in its actions, the message's protocol and path in scope, `proofOk`, `m.at` in its window and no revocation at or before `m.at`.

Both are Bool searches over `s.grants`; list order cannot affect the result, only whether it holds.

**`route : Host → State → Policy → Message → Outcome`:**
- relay, `sealedTo = owner`: steps 1–2 only (envelope-observable for a well-formed policy); pass → `receiptOnly`.
- relay, `sealedTo = node`, the type rule has `custody: owner`: steps 1–2; pass → `receiptOnly`.
- otherwise: `decide`, lifted (`admit w ↦ projected w`, `refuse ↦ refused`).

**`visible : State → Grant → Record → Time → Bool`** (the grantee view at query node time `t`): kind `delegation`; its chain valid at `t` (owner root, links, `proofOk`, no revocation at or before `t`, `t` in every window); `read` in its actions; the record in its protocol and under its path; every filter matches `viewOfRecord r`; every condition holds for `{sender := g.grantee, author := g.grantee, protocol := r.protocol, action := read}`; `history ∨ r.addedAt ≥ window.start`.

**Theorems** (proofs in `CredenzaProofs`; names are what the theorem index records). Each is listed with the requirement clause it proves:

```lean
-- Relationship required before admission
theorem stranger_refused : m.sender ≠ s.owner → m.sender ∉ s.relationships →
  decide s p m = .refuse .envelope "relationship-required"
-- Envelope rules see only the envelope
theorem envelope_observable : p.wf → m.sender = m'.sender →
  envelopeOutcome s p m = envelopeOutcome s p m'
-- Envelope policy is evaluated first (first denying rule, by list order)
theorem envelope_first_rule : passesRelationship s m → firstDeny .envelope s p m = some r →
  decide s p m = .refuse .envelope r.id
-- Author signature verified
theorem sig_refused : passesEnvelope s p m → m.authorSigOk = false →
  decide s p m = .refuse .admission "author-signature"
theorem admit_authenticated : decide s p m = .admit w →
  m.authorSigOk = true ∧ ∀ g ∈ witnessGrants s w, g.proofOk = true
-- Author bound to sender
theorem author_bound : decide s p m = .admit w →
  m.author = m.sender ∨ OwnerDelegationRelay s m ∨ AuthorRelayGrant s m
-- Relay grants are single-link
theorem author_relay_iff : AuthorRelayGrant s m ↔ ∃ g ∈ s.grants, g.kind = .relay ∧ g.issuer = m.author ∧
  g.grantee = m.sender ∧ g.parent = none ∧ g.scope.depth = 0 ∧ .process ∈ g.scope.actions ∧
  covers g.scope m ∧ g.proofOk = true ∧ inWindow g.scope.window m.at ∧ ¬ revokedBy s g.id m.at
-- Unknown protocol or path is refused
theorem unknown_protocol_refused : passesBinding s p m → lookupProtocol s m = none →
  decide s p m = .refuse .admission "unknown-protocol"
theorem unknown_path_refused : passesBinding s p m → lookupProtocol s m = some pr →
  lookupType pr m = none → decide s p m = .refuse .admission "unknown-path"
-- Protocol action rules match
theorem action_rule_sound : decide s p m = .admit (.protocolAction path ix) →
  ∃ t ar, typeRuleOf s m = some t ∧ t.actions[ix]? = some ar ∧ m.action ∈ ar.can ∧ whoMatches s m ar.who
theorem who_author_iff : whoMatches s m (.author anc) = true ↔
  ∃ r, ancestorAt s m anc = some r ∧ r.author = m.author
-- Admission carries a sound witness
theorem admit_sound : decide s p m = .admit w → Justifies s m w
theorem witness_priority : decide s p m = .admit w → WitnessFirst s m w
theorem relay_grant_no_authority : decide s p m = .admit (.grantChain c) →
  ∀ gid ∈ c, ∃ g ∈ s.grants, g.id = gid ∧ g.kind = .delegation
-- Grant chains attenuate
theorem within_trans : Scope.within a b → Scope.within b c → Scope.within a c
-- (chains are leaf first; `within` is strict in depth, so the root is compared with every other link)
theorem chain_within_root : ChainValid s m c → ∀ r, c.getLast? = some r → ∀ g ∈ c.dropLast, Scope.within g.scope r.scope
theorem chain_root_owner : ChainValid s m c → ∃ r, c.getLast? = some r ∧ r.issuer = s.owner
theorem chain_links_issuer : ChainValid s m c → ∀ pr ∈ parentPairs c, pr.1.issuer = pr.2.grantee
theorem cond_within_sound : condWithin a b → evalCond s x a → evalCond s x b
theorem filter_within_sound : filterWithin a b → matches v a → matches v b
-- Grant conditions and filters restrict
theorem grant_condition_holds : decide s p m = .admit (.grantChain c) →
  ∀ g ∈ chainGrants s c, evalCond s (ctxOf m) g.scope.condition ∧ matches (viewOf m) g.scope.filter
-- Delegation depth is bounded
theorem chain_depth_bound : ChainValid s m c → c.length ≤ s.maxDepth + 1
-- Grant validity is judged at node time
theorem chain_window : decide s p m = .admit (.grantChain c) →
  ∀ g ∈ chainGrants s c, inWindow g.scope.window m.at
-- Revocation cascades
theorem revoke_cascade : gid ∈ c → tr ≤ m.at → decide (s.revoke gid tr) p m ≠ .admit (.grantChain c)
theorem revoke_later_stable : m.at < tr → decide (s.revoke gid tr) p m = decide s p m
theorem revoke_no_new_admit : decide (s.revoke gid tr) p m = .admit w → ∃ w', decide s p m = .admit w'
-- Policy only restricts
theorem policy_restrict_only (h : ∀ r ∈ p, r ∈ q) : decide s q m = .admit w → decide s p m = .admit w
-- Refusals name stage and rule
theorem refusal_reason_closed : decide s p m = .refuse st id →
  st ≠ .post ∧ ((st, id) ∈ builtinReasons ∨ ∃ r ∈ p, r.id = id ∧ r.stage = st)
-- Relay never projects owner-custody messages
theorem relay_owner_custody : (m.sealedTo = .owner ∨ custodyOf s m = some .owner) →
  route .relay s p m = .receiptOnly ∨ ∃ id, route .relay s p m = .refused .envelope id
theorem route_core_is_decide : route .core s p m = liftDecision (decide s p m)
-- Grantee view is clipped to grant start
theorem view_clipped : ¬ g.scope.history → r.addedAt < g.scope.window.start → visible s g r t = false
theorem view_chain_revoked : (∃ g' ∈ chainOfGrant s g, revokedBy s g'.id t) → visible s g r t = false
theorem view_expired : ¬ inWindow g.scope.window t → visible s g r t = false
theorem view_needs_read : .read ∉ g.scope.actions → visible s g r t = false
theorem view_filter : matches (viewOfRecord r) g.scope.filter = false → visible s g r t = false
```

`builtinReasons := [(.envelope, "relationship-required"), (.admission, "author-signature"), (.admission, "author-binding"), (.admission, "unknown-protocol"), (.admission, "unknown-path"), (.admission, "no-authority")]`.

<option id="decide-theorems" outcome="chosen">

State theorems about `decide` itself, the function the oracle runs. Each requirement clause has a named theorem; priority and first-rule clauses get their own (`witness_priority`, `envelope_first_rule`) rather than being left to the oracle.

</option>

<option id="relational-spec" outcome="deferred">

A relational spec (`Admits s m w : Prop`) with `decide` proven sound and complete against it. It is cleaner, but it doubles the proof surface in M0. It can be added later as `decide_complete` without changing specs.

</option>

<option id="lean-functions-as-policy" outcome="rejected">

Policy as arbitrary Lean functions: not serializable, so it cannot be checked against Rust. The closed `Cond` and `Filter` languages are what M1 compiles policy records and grant conditions into.

</option>

### D2. Time and revocation

- motivated_by:: [[constraints#Tiramemsu never forgets]] {weight: primary, note: "revoked writes are kept and flagged"}
- motivated_by:: [[decisions#Grants as VCs]]

One clock in the model: node time (`Time := Nat`), the node's receive time, increasing within one owner file. M1 maps a grant's `validFrom`/`validUntil` (VC datetimes) to node time when it ingests the grant, and sets `Message.at` from its own clock; ADR 0013's `dateCreated` is client data and never reaches the model. Revocations carry the node time they were recorded, so `decide` is stable for messages received before a revocation (`revoke_later_stable`), and a revoked grantee loses read access from the revocation onward (`view_chain_revoked`).

<option id="node-time-timed-revoke" outcome="chosen">

Node time for everything, revocations timestamped. One axis keeps the model small; it is the axis that cannot be forged by a client.

</option>

<option id="two-axes" outcome="rejected">

Model transaction time and valid time separately. More faithful to tiramemsu, but every theorem would quantify over both clocks, and M0 has no consumer of valid time.

</option>

<option id="timeless-revoke" outcome="rejected">

`revoked : List Hash`. It cannot express ADR 0006's "kept and flagged": re-deciding an earlier admission after revocation would refuse it.

</option>

### D3. Relay routing on the envelope

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

`Message.sealedTo` comes from the TSP envelope's receiver VID. Messages sealed to the owner are routed from the envelope alone; `Policy.wf` makes envelope rules observable without plaintext, and `envelope_observable` proves the envelope outcome depends only on the sender.

<option id="sealed-to-field" outcome="chosen">

One field on `Message`. Minimal change; the theorem covers both the ciphertext case and the mistyped-sealing case (owner-custody path sealed to the node).

</option>

<option id="envelope-record" outcome="rejected">

Split `Message` into an `Envelope` and an optional plaintext. Cleaner, but it restructures every function and case for no extra guarantee in M0.

</option>

### D4. Rust refinement (`cz-model`, `cz-authz`)

- motivated_by:: [[decisions#Rust engineering baseline]]

`cz-model` mirrors every Lean structure as a Rust struct or enum with `serde` and the **same JSON field names and tags** (`#[serde(tag = "t")]` for inductives, constructor name as the tag). `cz-authz` exposes `decide(&State, &Policy, &Message) -> Decision`, `route(Host, …)`, `visible(…, at: Time)` and `Policy::wf`. Evaluation order and tie-breaks follow D1 line for line; each function carries `@tg: implements::` to its requirement.

Rules for `cz-authz`: no `HashMap` iteration in decision paths (`Vec` in Lean list order, or `BTreeMap`); no floats, no clock, no allocation-dependent behaviour; fuel identical to Lean.

<option id="hand-mirrored" outcome="chosen">

Hand-mirrored serde types; the oracle catches any mismatch.

</option>

<option id="generated-from-lean" outcome="deferred">

Generate `cz-model` from Lean structures with a small metaprogram. Deferred until the vocabulary stabilizes after M1.

</option>

### D5. Differential oracle

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

Case line:
```json
{"id": "…", "kind": "decide|route|visible", "expect": "error"?, "host": "relay|core", "state": {…}, "policy": […], "message": {…}, "grant": {…}, "record": {…}, "at": 0}
```
Result line: `{"id": "…", "result": {…}}` or `{"id": "…", "error": "…"}`.

- **Kind registry.** `lean/oracle/kinds.toml` lists each kind with its coverage buckets; `m0-hybrid-crypto` adds `accept`.
- **Lean runner.** `lake exe cz-oracle < cases.jsonl > results.jsonl`: a JSON codec using `Lean.Data.Json` in `tools/Oracle` only, calling the verified functions.
- **Rust runner.** `cargo test -p cz-oracle` generates cases, runs `cz-authz` in process and pipes the same cases to the Lean exe in batches of 10,000.
- **Comparison.** JCS equality of results. An error on either side fails the run unless the case says `expect: "error"`.
- **Generators.** proptest strategies over small universes: up to 4 VIDs, 3 protocols, 8 type rules, 6 grants (both kinds), chains of depth up to 4, 6 policy rules, record trees of depth up to 3, times in `0..100` with boundary bias. Biased so at least 30% of cases admit. Mutators: scope widening, dropped conjuncts, broken issuer links, revocation before/at/after `m.at`, policy supersets, `sealedTo` flips.
- **Coverage buckets.** Per kind, as listed in the differential-oracle spec; any empty bucket fails the run.
- **Corpus.** `lean/oracle/cases/*.jsonl` holds one case per spec scenario, named after it; `lean/oracle/cases/regressions/<hash>.jsonl` holds every shrunk disagreement, written by the harness.
- **Volume.** 100,000 generated cases per CI run, 10,000,000 nightly.
- **Deviations.** `lean/oracle/deviations.toml` entries `{case, reason, expires}`; reported every run; an entry past the run's UTC date fails CI.

<option id="rust-generates" outcome="chosen">

Rust owns generation, because Rust is the side that has to be exercised. Lean `Plausible` remains available for model-only sanity tests.

</option>

<option id="extract" outcome="rejected">

Extract Rust from Lean or the reverse: no mature path, and it would hide the second implementation that makes the oracle meaningful.

</option>

## Risks / Trade-offs

- **Model and code drift semantically although the oracle passes**, because generators never produce the relevant shape. → Coverage buckets per kind fail CI when empty; every spec scenario has a corpus case; nightly is 100× larger.
- **The model trusts its inputs** (`authorSigOk`, `proofOk`, `at`, `sealedTo`, facts). A bug in M1 ingest escapes the proofs. → The Purpose of the spec states the assumption; M1 specs must state how each input is produced and test it.
- **Grant conditions and filters enlarge the proof surface.** → Conditions reuse `Cond`; containment is syntactic (`conjuncts`), with one semantic lemma each.
- **Two implementations double the maintenance.** → The model stays first-order and small; anything not needed for an invariant lives only in Rust.
- **Relay grants with long windows** let a forwarder resubmit an author's messages. → Replay protection by message hash is M2 (adr:0012); listed in Non-goals.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change; ADR 0019 stays `proposed` until archive.

## Open Questions

- Nightly oracle volume (10M) may be tuned once timings are known.
- Whether `role` should also accept roles granted by grants (DWN-style) rather than only role records. Deferred to M1 protocol work; the current form is enough to prove action-rule soundness.
