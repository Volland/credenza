Every task carries three lines. **Spec** is what the task must produce, with links to the requirement or scenario it serves. **Proof** is the evidence that the result is correct: Lean theorems for critical-path definitions, refinement evidence (differential scenarios and corpus cases) for Rust, and named tests or fixtures for tooling. **Verify** is the command that shows the task is done, and its expected result.

All party-to-party communication is TSP (adr:0020). `Message.sender` and `Message.sealedTo` come from the TSP envelope, and there is no HTTP API. The model therefore never sees a transport other than TSP.

## 1. ADR and preconditions

- [x] 1.1 Review ADR 0019 (relay grants) with the decision-maker; keep `status: proposed` until archive, then set `accepted`.
  - **Spec:** `docs/adr/0019-relay-grants-owner-delegation-or-author-issued.md` states the two forms of author binding used by [[openspec:authorization-model#Author bound to sender]] and [[openspec:authorization-model#Relay grants are single-link]].
  - **Proof:** n/a (decision record). Evidence: a review note with the reviewer's name and date added under "More Information".
  - **Verify:** `grep -c '^status: proposed' docs/adr/0019-*.md` → `1`; `grep -c 'Reviewed by' docs/adr/0019-*.md` → `1`.
- [x] 1.2 Confirm `m0-toolchain` is archived (workspace, `policy-check`, theorem index available).
  - **Spec:** the change folder exists under `openspec/changes/archive/` and its capabilities `build-toolchain` and `proof-policy` exist under `openspec/specs/`.
  - **Proof:** n/a (precondition). Evidence: the archive folder.
  - **Verify:** `ls openspec/changes/archive | grep -c m0-toolchain` → `1`; `lake exe policy-check --self-test` → exit 0.

## 2. Lean model: types and helpers (authorization-model) — Lean first

- [x] 2.1 `Credenza/Authz/Types.lean`: every type of design D1 (incl. `GrantKind`, `Subject`, `Filter`, `Ctx`, `View`, `Host`, `Outcome`) with `DecidableEq` and `Repr`. Done when `lake build Credenza` passes.
  - **Spec:** the exact structures and inductives of design D1. `Message` carries `sender` and `sealedTo` (from the TSP envelope), `at : Time` (node time) and `authorSigOk : Bool`. `Grant` carries `kind` and `proofOk`. `State.revoked : List (Hash × Time)`. It serves every requirement of [[openspec:authorization-model#Relationship required before admission]] through [[openspec:authorization-model#Grantee view is clipped to grant start]].
  - **Proof:** no theorem is proved here; every theorem of group 4 is stated over these types. Evidence: `#guard` instances of `DecidableEq` on two `Message` values that differ only in `sealedTo`.
  - **Verify:** `lake build Credenza.Authz.Types` → 0 errors; `lake exe policy-check` → no `partial`/`unsafe`/`opaque` finding in `Credenza.Authz.Types`.
- [x] 2.2 `Credenza/Authz/Cond.lean`: `evalCond`, `matches` (filter), `conjuncts`, `condWithin`, `filterWithin`, `Policy.wf`.
  - **Spec:** `evalCond : State → Ctx → Cond → Bool`, where `fact pred who` looks up `(pred, ctx.sender | ctx.author)` in `s.facts`. `matches : View → Filter → Bool`. `conjuncts` flattens `and` and drops `always`/`any`. `condWithin c p := conjuncts p ⊆ conjuncts c`, and likewise `filterWithin`. `Policy.wf p` holds iff every `envelope` rule uses only `always`, `senderIn`, `fact _ .sender`, `not`, `and` or `or`. Serves [[openspec:authorization-model#Envelope rules see only the envelope]] and [[openspec:authorization-model#Grant chains attenuate]].
  - **Proof:** these definitions are the subjects of `cond_within_sound`, `filter_within_sound` (task 4.9) and `envelope_observable` (task 4.2). `#guard` cases: `Policy.wf [⟨"r", .envelope, .protocolIs "h"⟩] = false`; `condWithin (.and (.fact "kyc" .author) .always) (.fact "kyc" .author) = true`.
  - **Verify:** `lake build Credenza.Authz.Cond CredenzaTests.Authz.CondTest` → 0 errors, all `#guard` pass.
- [x] 2.3 `Credenza/Authz/Scope.lean`: `Scope.within` (Bool and Prop forms with `decide` correspondence), window containment `inWindow`, path prefix.
  - **Spec:** `Scope.within a b` holds when all of these hold:
    - same protocol;
    - `b.path <+: a.path`;
    - `a.actions ⊆ b.actions`;
    - `a.window` lies inside `b.window`, with `stop` semantics `[start, stop)` and `none` meaning unbounded;
    - `a.depth < b.depth`;
    - `a.history` only if `b.history` (a child never widens the view to records before its parent's start);
    - `condWithin a.condition b.condition` and `filterWithin a.filter b.filter`.

    `inWindow w t := w.start ≤ t ∧ ∀ s, w.stop = some s → t < s`. Serves [[openspec:authorization-model#Grant chains attenuate]] and [[openspec:authorization-model#Grant validity is judged at node time]].
  - **Proof:** lemma `within_iff_decide : Scope.withinB a b = true ↔ Scope.within a b` in `lean/CredenzaProofs/Authz/Basic.lean`, used by `within_trans` (task 4.9). `#guard`: `inWindow ⟨20, some 30⟩ 30 = false`.
  - **Verify:** `lake build Credenza.Authz.Scope CredenzaProofs.Authz.Scope` → 0 errors.
- [x] 2.4 `Credenza/Authz/Chain.lean`: resolution with fuel `maxDepth + 1`, `revokedBy` (timestamped), `ChainValid`, `chainGrants`, `chainOfGrant`.
  - **Spec:** `resolve : State → Hash → Nat → Option (List Grant)` follows `parent` links. It returns `none` on a missing link, on a cycle, or when the fuel `s.maxDepth + 1` runs out. `revokedBy s gid t := ∃ (g, tr) ∈ s.revoked, g = gid ∧ tr ≤ t`. `ChainValid s m c` is the conjunction listed under "Chain validity" in design D1. Serves [[openspec:authorization-model#Grant chains attenuate]], [[openspec:authorization-model#Delegation depth is bounded]], [[openspec:authorization-model#Revocation cascades]] and [[openspec:authorization-model#Grant conditions and filters restrict]].
  - **Proof:** subject of `chain_within_root`, `chain_root_owner`, `chain_links_issuer` (task 4.10), `chain_depth_bound` (4.12), `chain_window` (4.13) and `revoke_cascade` (4.14). `#guard` cases: two grants naming each other as parent → `resolve … = none` (scenario "Cyclic parent links"); revocation at 50 with `m.at = 60` → not valid.
  - **Verify:** `lake build Credenza.Authz.Chain CredenzaTests.Authz.ChainTest` → 0 errors; `lake exe policy-check` → no `partial` finding in `Credenza.Authz.Chain`.
- [x] 2.5 `Credenza/Authz/Relay.lean`: `OwnerDelegationRelay`, `AuthorRelayGrant`, `RelayOk`.
  - **Spec:** `OwnerDelegationRelay s m`: some grant with grantee `m.sender` resolves to a chain that satisfies `ChainValid` except the leaf-grantee-is-author clause, has `process` in its leaf actions, and covers `m.protocol`/`m.path` at `m.at`. `AuthorRelayGrant s m`: some grant has kind `relay`, issuer `m.author`, grantee `m.sender`, `parent = none`, depth 0, `process`, coverage, `proofOk`, `inWindow … m.at` and `¬ revokedBy s g.id m.at`. `RelayOk := m.author = m.sender ∨ OwnerDelegationRelay ∨ AuthorRelayGrant`, as Bool with a Prop correspondence. Serves [[openspec:authorization-model#Author bound to sender]] and [[openspec:authorization-model#Relay grants are single-link]] (adr:0019).
  - **Proof:** subject of `author_bound` and `author_relay_iff` (task 4.4). `#guard` cases for the scenarios "Relay grant issued by someone else" and "Relay grant with a parent".
  - **Verify:** `lake build Credenza.Authz.Relay CredenzaTests.Authz.RelayTest` → 0 errors, all `#guard` pass.
- [x] 2.6 `Credenza/Authz/Actions.lean`: `ancestorAt` (fuel = path length), `whoMatches`, least matching action rule.
  - **Spec:** `ancestorAt s m anc : Option Record` follows `m.parent` through `s.records` with fuel `m.path.length` and returns the first ancestor whose `path = anc`. `whoMatches` follows the semantics of [[openspec:authorization-model#Protocol action rules match]]. `firstActionMatch t m : Option Nat` returns the least index `ix` with `m.action ∈ ar.can ∧ whoMatches`.
  - **Proof:** subject of `who_author_iff` and `action_rule_sound` (task 4.6) and of `witness_priority` (4.8). `#guard` cases for "Reply by the thread's recipient" (index 0) and "Reply by someone else" (`none`).
  - **Verify:** `lake build Credenza.Authz.Actions CredenzaTests.Authz.ActionsTest` → 0 errors.

## 3. Lean model: decision functions

- [x] 3.1 `Credenza/Authz/Decide.lean`: `decide` in the order of design D1 steps 1–8, `firstDeny`, `envelopeOutcome`, `builtinReasons`, `Justifies`, `WitnessFirst`, `witnessGrants`.
  - **Spec:** `decide : State → Policy → Message → Decision`. Steps 1–2 are envelope checks: `relationship-required`, then the first denying `envelope` rule. Step 3 refuses `author-signature`. Step 4 refuses `author-binding`. Step 5 refuses `unknown-protocol` or `unknown-path`. Step 6 chooses the witness `owner`, then `protocolAction`, then `grantChain`, or refuses `no-authority`. Step 7 applies the first denying `admission` rule. Step 8 admits. `post` rules are never evaluated. `envelopeOutcome s p m : Option (Stage × String)` is steps 1–2 alone, computed from `m.sender` only. Serves every `decide` requirement of the spec.
  - **Proof:** subject of every `decide` theorem in group 4. `#guard` cases for "Stranger writes to a path anyone may create", "Owner needs no relationship", "Two denying rules", "Forged author" and "Protocol rule before grant".
  - **Verify:** `lake build Credenza.Authz.Decide CredenzaTests.Authz.DecideTest` → 0 errors; `lake exe policy-check` → no finding in `Credenza.Authz.Decide`.
- [x] 3.2 `Credenza/Authz/Route.lean`: `custodyOf`, `route` with `sealedTo`, `liftDecision`.
  - **Spec:** `route : Host → State → Policy → Message → Outcome` behaves as follows:
    - On the relay, a message with `sealedTo = .owner` gets `envelopeOutcome`; if that passes, the result is `receiptOnly`. The plaintext fields are never read.
    - On the relay, a message with `sealedTo = .node` whose `custodyOf = some .owner` gets `envelopeOutcome`; if that passes, the result is `receiptOnly`.
    - Every other case is `liftDecision (decide s p m)`.

    `sealedTo` is the receiver VID's custody in the TSP envelope. Serves [[openspec:authorization-model#Relay never projects owner-custody messages]].
  - **Proof:** subject of `relay_owner_custody` and `route_core_is_decide` (task 4.17). `#guard` cases for "Message sealed to the owner", "Owner-custody path sealed to the node" and "Node-custody message at the relay".
  - **Verify:** `lake build Credenza.Authz.Route CredenzaTests.Authz.RouteTest` → 0 errors.
- [x] 3.3 `Credenza/Authz/View.lean`: `visible` at query time `t`.
  - **Spec:** `visible : State → Grant → Record → Time → Bool`, exactly the conjunction in [[openspec:authorization-model#Grantee view is clipped to grant start]]: kind `delegation`; chain valid at `t`; `t` in every window; `read` among the actions; record in scope; filters match; conditions hold for the grantee; and either `history` or `r.addedAt ≥ window.start`.
  - **Proof:** subject of `view_clipped`, `view_chain_revoked`, `view_expired`, `view_needs_read` and `view_filter` (task 4.18). `#guard` cases for "Record older than the grant", "History grant", "Revoked parent", "Expired grant" and "Grant without read".
  - **Verify:** `lake build Credenza.Authz.View CredenzaTests.Authz.ViewTest` → 0 errors.
- [x] 3.4 Model unit tests (`#guard`) for one hand-written case per authorization-model scenario. Done when every non-`Machine-checked`, non-`Differential` scenario has a `#guard`.
  - **Spec:** library `CredenzaTests` (`lean/CredenzaTests/Authz/*Test.lean`, added to `lakefile.lean`, not a verified module). The scenario cases themselves live in `lean/tools/Oracle/Scenarios.lean`, shared with the oracle corpus (task 5.4). Each `#guard` is preceded by the comment `-- scenario: <Requirement> / <Scenario>`.
  - **Proof:** n/a (example checks). The theorems of group 4 generalize these cases.
  - **Verify:** `lake build CredenzaTests` → 0 errors; `grep -h -- '-- scenario:' lean/CredenzaTests/Authz/*.lean | sort -u | wc -l` equals `grep -E '^#### Scenario: ' openspec/changes/m0-authz-model/specs/authorization-model/spec.md | grep -vE 'Machine-checked|Differential' | wc -l`.

## 4. Theorems and theorem index

All proofs go in `lean/CredenzaProofs/Authz/<File>.lean`. Each index entry is keyed by the exact requirement name in `lean/policy/theorem-index.toml`. A shared check applies to every task in this group: `lake build CredenzaProofs` → 0 errors, and `lake exe policy-check --change m0-authz-model` lists the requirement as proven, not pending. That check is assumed in each **Verify** below.

- [x] 4.1 Prove `stranger_refused`, `envelope_first_rule`; index under "Relationship required before admission" and "Envelope policy is evaluated first".
  - **Spec:** [[openspec:authorization-model#Relationship required before admission]] and [[openspec:authorization-model#Envelope policy is evaluated first]].
  - **Proof:** in `Envelope.lean`:
    - `stranger_refused : m.sender ≠ s.owner → m.sender ∉ s.relationships → decide s p m = .refuse .envelope "relationship-required"`
    - `envelope_first_rule : passesRelationship s m → firstDeny .envelope s p m = some r → decide s p m = .refuse .envelope r.id`

    Index keys: "Relationship required before admission" = [stranger_refused]; "Envelope policy is evaluated first" = [envelope_first_rule].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict` → no `axiom-set` finding for `stranger_refused` or `envelope_first_rule` (axioms ⊆ {propext, Classical.choice, Quot.sound}).
- [x] 4.2 Prove `envelope_observable`; index under "Envelope rules see only the envelope".
  - **Spec:** [[openspec:authorization-model#Envelope rules see only the envelope]]. Envelope outcomes depend only on what the TSP envelope reveals.
  - **Proof:** `envelope_observable : p.wf → m.sender = m'.sender → envelopeOutcome s p m = envelopeOutcome s p m'` in `Envelope.lean`, using the helper lemma `evalCond_envelope_fragment`. Index key: "Envelope rules see only the envelope" = [envelope_observable].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Envelope rules see only the envelope'` → `0`.
- [x] 4.3 Prove `sig_refused`, `admit_authenticated`; index under "Author signature verified".
  - **Spec:** [[openspec:authorization-model#Author signature verified]].
  - **Proof:** in `Authn.lean`:
    - `sig_refused : passesEnvelope s p m → m.authorSigOk = false → decide s p m = .refuse .admission "author-signature"`
    - `admit_authenticated : decide s p m = .admit w → m.authorSigOk = true ∧ ∀ g ∈ witnessGrants s w, g.proofOk = true`

    Index key: "Author signature verified" = [sig_refused, admit_authenticated].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Author signature verified'` → `0`.
- [x] 4.4 Prove `author_bound`; index under "Author bound to sender". Prove `author_relay_iff`; index under "Relay grants are single-link".
  - **Spec:** [[openspec:authorization-model#Author bound to sender]] and [[openspec:authorization-model#Relay grants are single-link]] (adr:0019).
  - **Proof:** in `Relay.lean`:
    - `author_bound : decide s p m = .admit w → m.author = m.sender ∨ OwnerDelegationRelay s m ∨ AuthorRelayGrant s m`
    - `author_relay_iff : AuthorRelayGrant s m ↔ ∃ g ∈ s.grants, g.kind = .relay ∧ g.issuer = m.author ∧ g.grantee = m.sender ∧ g.parent = none ∧ g.scope.depth = 0 ∧ .process ∈ g.scope.actions ∧ covers g.scope m ∧ g.proofOk = true ∧ inWindow g.scope.window m.at ∧ ¬ revokedBy s g.id m.at`

    Index keys: "Author bound to sender" = [author_bound]; "Relay grants are single-link" = [author_relay_iff].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -cE 'pending.*(Author bound to sender|Relay grants are single-link)'` → `0`.
- [x] 4.5 Prove `unknown_protocol_refused`, `unknown_path_refused`; index under "Unknown protocol or path is refused".
  - **Spec:** [[openspec:authorization-model#Unknown protocol or path is refused]].
  - **Proof:** in `Protocol.lean`:
    - `unknown_protocol_refused : passesBinding s p m → lookupProtocol s m = none → decide s p m = .refuse .admission "unknown-protocol"`
    - `unknown_path_refused : passesBinding s p m → lookupProtocol s m = some pr → lookupType pr m = none → decide s p m = .refuse .admission "unknown-path"`

    Index key: "Unknown protocol or path is refused" = [unknown_protocol_refused, unknown_path_refused].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Unknown protocol or path'` → `0`.
- [x] 4.6 Prove `who_author_iff`, `action_rule_sound`; index under "Protocol action rules match".
  - **Spec:** [[openspec:authorization-model#Protocol action rules match]].
  - **Proof:** in `Actions.lean`:
    - `who_author_iff : whoMatches s m (.author anc) = true ↔ ∃ r, ancestorAt s m anc = some r ∧ r.author = m.author`
    - `action_rule_sound : decide s p m = .admit (.protocolAction path ix) → ∃ t ar, typeRuleOf s m = some t ∧ t.actions[ix]? = some ar ∧ m.action ∈ ar.can ∧ whoMatches s m ar.who`

    Index key: "Protocol action rules match" = [who_author_iff, action_rule_sound].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Protocol action rules match'` → `0`.
- [x] 4.7 Prove `admit_sound`; index under "Admission carries a sound witness".
  - **Spec:** [[openspec:authorization-model#Admission carries a sound witness]]. `Justifies s m w` covers action, path, protocol and node time for each witness kind.
  - **Proof:** `admit_sound : decide s p m = .admit w → Justifies s m w` in `Witness.lean`. Index key: "Admission carries a sound witness" = [admit_sound].
  - **Verify:** `lake exe policy-check --change m0-authz-model` → the entry lists `admit_sound` as found and passing the axiom rule.
- [x] 4.8 Prove `witness_priority`, `relay_grant_no_authority`; add to the same index entry.
  - **Spec:** [[openspec:authorization-model#Admission carries a sound witness]], the priority-order clause and the "relay grant never in a witness" clause.
  - **Proof:** in `Witness.lean`:
    - `witness_priority : decide s p m = .admit w → WitnessFirst s m w`
    - `relay_grant_no_authority : decide s p m = .admit (.grantChain c) → ∀ gid ∈ c, ∃ g ∈ s.grants, g.id = gid ∧ g.kind = .delegation`

    Index key: "Admission carries a sound witness" = [admit_sound, witness_priority, relay_grant_no_authority].
  - **Verify:** `grep -A3 '"Admission carries a sound witness"' lean/policy/theorem-index.toml | grep -c 'relay_grant_no_authority'` → `1`; `lake exe policy-check --change m0-authz-model --strict` → exit 0 for this entry.
- [x] 4.9 Prove `within_trans`, `cond_within_sound`, `filter_within_sound`.
  - **Spec:** [[openspec:authorization-model#Grant chains attenuate]], the transitivity and semantic-containment clauses.
  - **Proof:** in `Scope.lean`:
    - `within_trans : Scope.within a b → Scope.within b c → Scope.within a c`
    - `cond_within_sound : condWithin a b → evalCond s x a → evalCond s x b`
    - `filter_within_sound : filterWithin a b → matches v a → matches v b`
  - **Verify:** `lake build CredenzaProofs.Authz.Scope` → 0 errors; `lake exe policy-check --change m0-authz-model --strict` → no `axiom-set` finding for the three theorems (indexed under "Grant chains attenuate").
- [x] 4.10 Prove `chain_within_root`, `chain_root_owner`, `chain_links_issuer`; index all six under "Grant chains attenuate".
  - **Spec:** [[openspec:authorization-model#Grant chains attenuate]].
  - **Proof:** in `Chain.lean`:
    - `chain_within_root : ChainValid s m c → ∀ r, c.getLast? = some r → ∀ g ∈ c.dropLast, Scope.within g.scope r.scope` (every link except the root itself, since `within` is strict in depth)
    - `chain_root_owner : ChainValid s m c → ∃ r, c.getLast? = some r ∧ r.issuer = s.owner`
    - `chain_links_issuer : ChainValid s m c → ∀ pr ∈ parentPairs c, pr.1.issuer = pr.2.grantee`

    Index key: "Grant chains attenuate" = [within_trans, chain_within_root, chain_root_owner, chain_links_issuer, cond_within_sound, filter_within_sound].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Grant chains attenuate'` → `0`.
- [x] 4.11 Prove `grant_condition_holds`; index under "Grant conditions and filters restrict".
  - **Spec:** [[openspec:authorization-model#Grant conditions and filters restrict]].
  - **Proof:** `grant_condition_holds : decide s p m = .admit (.grantChain c) → ∀ g ∈ chainGrants s c, evalCond s (ctxOf m) g.scope.condition ∧ matches (viewOf m) g.scope.filter` in `Chain.lean`. Index key: "Grant conditions and filters restrict" = [grant_condition_holds].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Grant conditions and filters restrict'` → `0`.
- [x] 4.12 Prove `chain_depth_bound`; index under "Delegation depth is bounded".
  - **Spec:** [[openspec:authorization-model#Delegation depth is bounded]].
  - **Proof:** `chain_depth_bound : ChainValid s m c → c.length ≤ s.maxDepth + 1` in `Chain.lean`, by induction on the fuel. Index key: "Delegation depth is bounded" = [chain_depth_bound].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Delegation depth is bounded'` → `0`.
- [x] 4.13 Prove `chain_window`; index under "Grant validity is judged at node time".
  - **Spec:** [[openspec:authorization-model#Grant validity is judged at node time]]. `m.at` is node time: it is set at TSP receipt and never taken from client data.
  - **Proof:** `chain_window : decide s p m = .admit (.grantChain c) → ∀ g ∈ chainGrants s c, inWindow g.scope.window m.at` in `Time.lean`. Index key: "Grant validity is judged at node time" = [chain_window].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*judged at node time'` → `0`.
- [x] 4.14 Prove `revoke_cascade`, `revoke_later_stable`, `revoke_no_new_admit`; index under "Revocation cascades".
  - **Spec:** [[openspec:authorization-model#Revocation cascades]]. `s.revoke gid tr` appends `(gid, tr)`.
  - **Proof:** in `Revoke.lean`:
    - `revoke_cascade : gid ∈ c → tr ≤ m.at → decide (s.revoke gid tr) p m ≠ .admit (.grantChain c)`
    - `revoke_later_stable : m.at < tr → decide (s.revoke gid tr) p m = decide s p m`
    - `revoke_no_new_admit : decide (s.revoke gid tr) p m = .admit w → ∃ w', decide s p m = .admit w'`

    Index key: "Revocation cascades" = [revoke_cascade, revoke_later_stable, revoke_no_new_admit].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Revocation cascades'` → `0`.
- [x] 4.15 Prove `policy_restrict_only` (stage-by-stage first-deny lemma first, then the theorem); index under "Policy only restricts".
  - **Spec:** [[openspec:authorization-model#Policy only restricts]].
  - **Proof:** in `Policy.lean`:
    - lemma `firstDeny_mono : (∀ r ∈ p, r ∈ q) → firstDeny st s q m = none → firstDeny st s p m = none`
    - then `policy_restrict_only (h : ∀ r ∈ p, r ∈ q) : decide s q m = .admit w → decide s p m = .admit w`

    Index key: "Policy only restricts" = [policy_restrict_only].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Policy only restricts'` → `0`.
- [x] 4.16 Prove `refusal_reason_closed`; index under "Refusals name stage and rule".
  - **Spec:** [[openspec:authorization-model#Refusals name stage and rule]]. `builtinReasons` holds the six (stage, id) pairs of design D1.
  - **Proof:** `refusal_reason_closed : decide s p m = .refuse st id → st ≠ .post ∧ ((st, id) ∈ builtinReasons ∨ ∃ r ∈ p, r.id = id ∧ r.stage = st)` in `Refusal.lean`. Index key: "Refusals name stage and rule" = [refusal_reason_closed].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Refusals name stage and rule'` → `0`.
- [x] 4.17 Prove `relay_owner_custody`, `route_core_is_decide`; index under "Relay never projects owner-custody messages".
  - **Spec:** [[openspec:authorization-model#Relay never projects owner-custody messages]]. `sealedTo` comes from the TSP envelope.
  - **Proof:** in `Route.lean`:
    - `relay_owner_custody : (m.sealedTo = .owner ∨ custodyOf s m = some .owner) → route .relay s p m = .receiptOnly ∨ ∃ id, route .relay s p m = .refused .envelope id`
    - `route_core_is_decide : route .core s p m = liftDecision (decide s p m)`

    Index key: "Relay never projects owner-custody messages" = [relay_owner_custody, route_core_is_decide].
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Relay never projects'` → `0`.
- [x] 4.18 Prove `view_clipped`, `view_chain_revoked`, `view_expired`, `view_needs_read`, `view_filter`; index under "Grantee view is clipped to grant start".
  - **Spec:** [[openspec:authorization-model#Grantee view is clipped to grant start]].
  - **Proof:** in `View.lean`:
    - `view_clipped : ¬ g.scope.history → r.addedAt < g.scope.window.start → visible s g r t = false`
    - `view_chain_revoked : (∃ g' ∈ chainOfGrant s g, revokedBy s g'.id t) → visible s g r t = false`
    - `view_expired : ¬ inWindow g.scope.window t → visible s g r t = false`
    - `view_needs_read : .read ∉ g.scope.actions → visible s g r t = false`
    - `view_filter : matches (viewOfRecord r) g.scope.filter = false → visible s g r t = false`

    Index key: "Grantee view is clipped to grant start" = all five.
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict 2>&1 | grep -c 'pending.*Grantee view'` → `0`.
- [x] 4.19 Run `lake exe policy-check --change m0-authz-model --strict`; no pending entry remains.
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements]] applied to this change. Every one of the 18 authorization-model requirements is indexed, and every indexed theorem mentions a verified constant (`index-mentions-model`).
  - **Proof:** the union of tasks 4.1–4.18.
  - **Verify:** `lake exe policy-check --change m0-authz-model --strict` → exit 0; `grep -c '^\[\[requirement\]\]' lean/policy/theorem-index.toml` ≥ 18.

## 5. Oracle case format and Lean runner (differential-oracle)

- [x] 5.1 Write `lean/oracle/schema.json` for cases and results (constructor tags = Lean constructor names) and `lean/oracle/kinds.toml` registering `decide`, `route`, `visible` with their buckets.
  - **Spec:** [[openspec:differential-oracle#Shared case format]] (`id`, `kind`, optional `expect: "error"`, and per-kind payloads as in design D5) and [[openspec:differential-oracle#Generated coverage]] (buckets per kind).
  - **Proof:** n/a (ordinary capability). Evidence: the scenario "Registered kinds" and schema validation of every corpus line.
  - **Verify:** every line of `lean/oracle/cases/authorization-model.jsonl` validates against `lean/oracle/schema.json` (draft 2020-12, Python `jsonschema`); `grep -cE '^\[kinds\.(decide|route|visible)\]' lean/oracle/kinds.toml` → `3`.
- [x] 5.2 `tools/Oracle/Json.lean` (module `Oracle.Json`): decode/encode every model type with `Lean.Data.Json`; round-trip `#guard`s in `CredenzaTests.Authz.JsonTest`.
  - **Spec:** `FromJson`/`ToJson` for every type of design D1 using the field names of D1 and tag field `t` set to the constructor name. This is shell code and not a verified module.
  - **Proof:** n/a (shell code). Evidence: `#guard (fromJson? (toJson x) = .ok x)` for one value of each type, including `Message` with `sealedTo := .owner`.
  - **Verify:** `lake build Oracle.Json CredenzaTests` → 0 errors; `lake exe policy-check` (runtime root `Oracle.Main`, `Lean.Data.Json` listed in `policy/toolchain-imports.txt`) → no `runtime-imports` finding.
- [x] 5.3 `cz-oracle` exe: stdin cases → stdout results, error result per bad case (unknown kind, decode failure), calling only verified definitions. Done when 10,000 piped cases yield 10,000 matching result lines.
  - **Spec:** [[openspec:differential-oracle#Lean runner]] and [[openspec:differential-oracle#Shared case format]] (scenario "Unknown kind").
  - **Proof:** n/a (ordinary capability). Evidence: the runtime import closure of `cz-oracle` contains only verified modules plus `tools/Oracle` (policy-check rule), the fixture `lean/oracle/fixtures/unknown-kind.jsonl`, and `scripts/oracle-batch N`, which writes N cases cycling the corpus with unique ids (a 10,000-line fixture would be several MB).
  - **Verify:** `scripts/oracle-batch 10000 | lake exe cz-oracle | wc -l` → `10000`, ids in order; `lake exe cz-oracle < lean/oracle/fixtures/unknown-kind.jsonl | grep -c '"error"'` → `1`.
- [x] 5.4 Corpus `lean/oracle/cases/authorization-model.jsonl`: one case per scenario, named after it.
  - **Spec:** [[openspec:differential-oracle#Scenario corpus]]. Case `id` = `authorization-model/<Requirement>/<Scenario>`, with `#2`, `#3` for further cases of one scenario. The cases are written once in `lean/tools/Oracle/Scenarios.lean` and emitted with `lake exe cz-oracle --emit-corpus`.
  - **Proof:** refinement evidence for every `Differential` scenario of authorization-model. Each case's expected result equals the Lean runner's output.
  - **Verify:** `jq -r .id lean/oracle/cases/authorization-model.jsonl | sort -u | wc -l` ≥ the number of `#### Scenario:` lines in the authorization-model spec; `lake exe cz-oracle < lean/oracle/cases/authorization-model.jsonl | grep -c '"error"'` → `0`.
- [x] 5.5 `lean/oracle/deviations.toml` (empty) with schema `{case, reason, expires}`; create `lean/oracle/cases/regressions/`.
  - **Spec:** [[openspec:differential-oracle#Deviations expire]] and [[openspec:differential-oracle#Disagreements become regression cases]].
  - **Proof:** n/a (ordinary capability). Evidence: fixture `lean/oracle/fixtures/deviation-expired.toml` used by task 7.6.
  - **Verify:** `test -d lean/oracle/cases/regressions && test -f lean/oracle/deviations.toml` → exit 0.

## 6. Rust refinement (cz-model, cz-authz)

- [x] 6.1 `cz-model`: serde mirrors of every Lean type with identical field names and `#[serde(tag = "t")]` tags; round-trip tests against the corpus.
  - **Spec:** design D4. One Rust type per Lean type. `Message { author, sender, sealed_to, … }` renamed to the Lean field names (`#[serde(rename_all = "camelCase")]`). No logic besides `decode_case`.
  - **Proof:** refinement evidence: every line of `authorization-model.jsonl` decodes and re-encodes to the same JCS bytes.
  - **Verify:** `cargo test -p cz-model --test corpus corpus_round_trip` → pass; `cargo build -p cz-model --target wasm32-unknown-unknown --no-default-features` → success.
- [x] 6.2 `cz-authz::cond`: `eval_cond`, `matches`, `conjuncts`, `cond_within`, `filter_within`, `Policy::wf`.
  - **Spec:** mirrors task 2.2: `fn eval_cond(s: &State, ctx: &Ctx, c: &Cond) -> bool`, `fn wf(&self) -> bool`. Serves [[openspec:authorization-model#Envelope rules see only the envelope]].
  - **Proof:** refinement evidence: the Differential scenario "Differential envelope observability" (`Policy.wf` is compared too) and the corpus case `authorization-model/Envelope rules see only the envelope/Plaintext condition at the envelope`.
  - **Verify:** `cargo test -p cz-authz cond::` → pass; `cargo test -p cz-oracle --test metamorphic envelope_observability` → 0 disagreements.
- [x] 6.3 `cz-authz::scope` and `::chain`: `within`, resolution with the same fuel, timestamped revocation, validity — `Vec`/`BTreeMap` only.
  - **Spec:** mirrors tasks 2.3 and 2.4. `resolve` uses fuel `max_depth + 1`, and `revoked_by(s, gid, t)` compares `tr <= t`. Serves [[openspec:authorization-model#Grant chains attenuate]], [[openspec:authorization-model#Delegation depth is bounded]] and [[openspec:authorization-model#Revocation cascades]].
  - **Proof:** refinement evidence: the Differential scenarios "Differential chain validity", "Differential depth bound" and "Differential revocation", and the corpus cases "Cyclic parent links" and "Revoked middle link".
  - **Verify:** `cargo test -p cz-oracle --test differential -- chain_validity depth_bound` and `cargo test -p cz-oracle --test metamorphic revocation` → 0 disagreements; `grep -rn 'HashMap' crates/cz-authz/src | wc -l` → `0`.
- [x] 6.4 `cz-authz::relay` and `::actions`: `relay_ok`, `ancestor_at`, `who_matches`.
  - **Spec:** mirrors tasks 2.5 and 2.6. Serves [[openspec:authorization-model#Author bound to sender]], [[openspec:authorization-model#Relay grants are single-link]] and [[openspec:authorization-model#Protocol action rules match]].
  - **Proof:** refinement evidence: the Differential scenarios "Differential author binding", "Differential relay grant validity" and "Differential action rules", and the corpus cases "Agent forwards under the author's relay grant" and "Reply by the thread's recipient".
  - **Verify:** `cargo test -p cz-oracle --test differential -- author_binding relay_grant action_rules` → 0 disagreements.
- [x] 6.5 `cz-authz::decide`: evaluation order of design D1 line by line.
  - **Spec:** `pub fn decide(s: &State, p: &Policy, m: &Message) -> Decision`, steps 1–8 of design D1 in order, with refusal ids exactly as in `builtinReasons`.
  - **Proof:** refinement evidence: every `decide` Differential scenario, and the bucket set (every built-in refusal reason and every witness kind) non-empty in the run.
  - **Verify:** `ORACLE_CASES=100000 cargo test -p cz-oracle --test differential refusal_reasons` → 0 disagreements, buckets non-empty.
- [x] 6.6 `cz-authz::route` and `::view`.
  - **Spec:** mirrors tasks 3.2 and 3.3: `pub fn route(h: Host, s: &State, p: &Policy, m: &Message) -> Outcome`; `pub fn visible(s: &State, g: &Grant, r: &Record, t: Time) -> bool`.
  - **Proof:** refinement evidence: "Differential custody routing" (both hosts, both `sealedTo` values), "Differential view", and the corpus cases "Message sealed to the owner" and "Revoked parent".
  - **Verify:** `cargo test -p cz-oracle --test metamorphic custody_routing` and `cargo test -p cz-oracle --test differential view` → 0 disagreements.
- [x] 6.7 Fuzz target for oracle case decoding (`cz-model` `decode_case`), registered in `fuzz/parsers.toml`.
  - **Spec:** [[openspec:build-toolchain#Parsers are fuzzed]]. `pub fn decode_case(bytes: &[u8]) -> Result<Case, DecodeError>` never panics.
  - **Proof:** n/a. Evidence: the fuzz target `decode_case` runs crash-free.
  - **Verify:** `cargo +nightly fuzz run decode_case -- -max_total_time=60` → no crash; `scripts/pin-check` parser-coverage step → pass.
- [x] 6.8 Annotate each function with `@tg: implements:: [[openspec:authorization-model#<Requirement>]]`.
  - **Spec:** one annotation per requirement on the function that realizes it. `decide` carries several, and `relay_ok` carries "Author bound to sender" and "Relay grants are single-link".
  - **Proof:** n/a. Evidence: `tg trace` shows every requirement implemented.
  - **Verify:** `tg trace authorization-model --gaps` → no "unimplemented" entry; `tg check` → pass.
- [x] 6.9 Unit tests per non-proof scenario with `@tg: verifies:: [[openspec:authorization-model#<Requirement>#<Scenario>]]` directly above each test (e.g. Forged author, Agent forwards under the author's relay grant, Write before revocation, Message sealed to the owner, Revoked parent).
  - **Spec:** one Rust test per non-`Machine-checked`, non-`Differential` scenario, asserting the exact THEN value (for example `Decision::Refuse(Stage::Admission, "author-signature")`).
  - **Proof:** n/a (example tests). These tests assert the same values as the `#guard` cases of task 3.4.
  - **Verify:** `cargo test -p cz-authz --test scenarios` → pass; `tg trace authorization-model --gaps` → no "unverified" scenario except the Machine-checked ones covered by the theorem index.

## 7. Differential harness (cz-oracle)

- [x] 7.1 proptest strategies for State, Policy, Message, Grant chains (both kinds), record trees, times with boundary bias; ≥30% admissions.
  - **Spec:** design D5 generators: ≤4 VIDs, ≤3 protocols, ≤8 type rules, ≤6 grants of kinds `delegation` and `relay`, chain depth ≤4, ≤6 policy rules, record trees of depth ≤3, times in `0..100` biased to window edges, and both `sealedTo` values.
  - **Proof:** n/a (ordinary capability). Evidence: a generator statistics test.
  - **Verify:** `cargo test -p cz-oracle --test harness generator_stats -- --nocapture` → admission rate ≥ 0.30 over 10,000 `decide` cases.
- [x] 7.2 Mutators: widening, dropped conjuncts, broken issuer links, revocation before/at/after `m.at`, policy supersets, `sealedTo` flips, same-sender pairs.
  - **Spec:** each mutator is a function `Case → Case` used by the metamorphic suites of task 7.7 and the Differential scenarios that name it.
  - **Proof:** n/a. Evidence: per-mutator unit tests showing that the mutation changes the intended field only.
  - **Verify:** `cargo test -p cz-oracle --lib mutators::` → pass.
- [x] 7.3 Runner: batch cases through `cz-authz` and the Lean exe; JCS comparison; error results fail unless `expect: "error"`; shrunk counterexamples written to `cases/regressions/<hash>.jsonl`.
  - **Spec:** [[openspec:differential-oracle#Results compared canonically]] and [[openspec:differential-oracle#Disagreements become regression cases]]. Batches of 10,000 go to `lake exe cz-oracle`.
  - **Proof:** n/a (ordinary capability). Evidence: the seeded fixtures `disagree-witness` (a Rust build with the `seed-bug` feature that swaps witness order) and `both-error`.
  - **Verify:** `cargo test -p cz-oracle --features seed-bug --test seed_bug runner_reports_disagreement` → pass (the run fails as expected and reports both results, the shrunk case and the regression file; the test points the regression directory at a scratch directory, a real run writes to `cases/regressions/`); `cargo test -p cz-oracle --test harness both_sides_error_fails` → pass.
- [x] 7.4 Coverage buckets from `kinds.toml`, failing on any empty bucket.
  - **Spec:** [[openspec:differential-oracle#Generated coverage]].
  - **Proof:** n/a. Evidence: fixture generator `no-author-binding` (filters out `author-binding` refusals).
  - **Verify:** `cargo test -p cz-oracle --test harness empty_bucket_fails` → pass, and the empty bucket is `decide/refuse:admission:author-binding`.
- [x] 7.5 Corpus runner: every file under `cases/` and `cases/regressions/`; scenario-coverage check (every `Differential` scenario of a critical-path spec has a case named after it).
  - **Spec:** [[openspec:differential-oracle#Scenario corpus]].
  - **Proof:** n/a. Evidence: a fixture spec with an extra `Differential` scenario that has no case.
  - **Verify:** `cargo test -p cz-oracle --test harness corpus_all_pass scenario_without_case_fails` → pass.
- [x] 7.6 Deviations reporting and expiry against the run's UTC date.
  - **Spec:** [[openspec:differential-oracle#Deviations expire]]. The date comes from `OracleClock` (injected; CI uses UTC today).
  - **Proof:** n/a. Evidence: fixture `deviation-expired.toml` with `expires = 2000-01-01`.
  - **Verify:** `cargo test -p cz-oracle --test harness expired_deviation_fails` → pass.
- [x] 7.7 Metamorphic suites: restrict-only (policy superset), revocation (random link, random time), custody (same message on both hosts and both `sealedTo`), envelope observability (same sender pairs).
  - **Spec:** the Differential scenarios "Differential restrict-only", "Differential revocation", "Differential custody routing" and "Differential envelope observability". Each suite also asserts the metamorphic relation on the Rust side alone.
  - **Proof:** refinement evidence for `policy_restrict_only`, `revoke_*`, `relay_owner_custody` and `envelope_observable`. The Lean side is proven; the Rust side is tested on the same relations.
  - **Verify:** `ORACLE_FOCUSED=100000 cargo test -p cz-oracle --test metamorphic` → 0 violations, 0 disagreements.
- [x] 7.8 CI (100k) and nightly (10M) configurations; wire into `scripts/ci.sh`.
  - **Spec:** [[openspec:differential-oracle#Generated coverage]] volumes. `ORACLE_CASES` defaults to 100,000 in CI and 10,000,000 nightly (`.github/workflows/nightly.yml`, job `oracle`, seed = run number); `ORACLE_FOCUSED` sets the cases per focused suite (5,000; 200,000 nightly).
  - **Proof:** n/a. Evidence: the CI log of one run.
  - **Verify:** `grep -c 'cz-oracle' scripts/ci.sh` ≥ 1; `ORACLE_CASES=100000 scripts/ci.sh` → exit 0.
- [x] 7.9 Annotate every `Differential` scenario's test with `@tg: verifies::`, and the harness, runner and deviation code with `@tg: implements:: [[openspec:differential-oracle#<Requirement>]]`.
  - **Spec:** one `verifies` per authorization-model `Differential` scenario (18), and one `implements` per differential-oracle requirement (7).
  - **Proof:** n/a. Evidence: `tg trace` coverage.
  - **Verify:** `grep -rc '@tg: verifies:: \[\[openspec:authorization-model#.*#Differential' crates/cz-oracle | awk -F: '{s+=$2} END {print s}'` ≥ 18; `tg trace differential-oracle --gaps` → no "unimplemented".
- [x] 7.10 Annotate tests for differential-oracle scenarios (Unknown kind, Registered kinds, Batch run, Disagreement, Both sides error, Empty bucket, Scenario without a case, Disagreement recorded, Fixed bug stays fixed, Expired deviation) with `@tg: verifies:: [[openspec:differential-oracle#<Requirement>#<Scenario>]]`, each using a seeded fixture.
  - **Spec:** all 10 scenarios of the differential-oracle spec, each with its fixture from tasks 5.3–7.6.
  - **Proof:** n/a (ordinary capability). Evidence: the seeded-fixture tests.
  - **Verify:** `tg trace differential-oracle --gaps` → no "unverified" scenario.

## 8. Docs and typed graph

- [x] 8.1 Add `authorization-model` and `differential-oracle` sections to `tg.md/architecture.md` and its `openspec:` frontmatter, linking the decisions they realize.
  - **Spec:** `openspec: [build-toolchain, proof-policy, authorization-model, differential-oracle]`. Each section has a leading paragraph of at most 250 characters, plus `cites::`/`motivated_by::` edges to `[[decisions#Lean-guided specification]]`, `[[decisions#Relay grants]]` and `[[decisions#Node VID and custody]]`.
  - **Proof:** n/a. Evidence: `tg check`.
  - **Verify:** `tg check` → all checks passed; `grep -c 'authorization-model' tg.md/architecture.md` ≥ 1.
- [x] 8.2 Record design decisions D1–D5 as `type: Decision` sections with `motivated_by::` edges (to `[[decisions#Relay grants]]`, `[[constraints#Tiramemsu never forgets]]`, `[[decisions#Node VID and custody]]`, …) and their options; record `[[constraints#TSP wire protocol]]` `constrains::` `[[openspec:authorization-model#Relay never projects owner-custody messages]]` {strength: must}.
  - **Spec:** five Decision sections in `tg.md/decisions-authz.md` with `<option>` elements carrying the outcomes given in design.md, and one `constrains::` edge in `tg.md/constraints.md`.
  - **Proof:** n/a. Evidence: `tg ontology check`.
  - **Verify:** `tg ontology check` → all typed edges agree; `tg cypher "MATCH (c)-[r:constrains]->(q) WHERE q.title = 'Relay never projects owner-custody messages' RETURN count(r)"` → `1`.
- [x] 8.3 Extend `lean/README.md` with the authorization model's input assumptions (node time, `sealedTo`, verified flags, facts).
  - **Spec:** a section "Inputs the node supplies" stating that `at` is node time, `sealedTo` and `sender` come from the TSP envelope, `authorSigOk` and `proofOk` come from verification at ingest, and facts are computed by M1.
  - **Proof:** n/a (documentation).
  - **Verify:** `grep -c 'sealedTo' lean/README.md` ≥ 1; `grep -c 'node time' lean/README.md` ≥ 1.
- [x] 8.4 Run `tg check`, `tg ontology check`, `tg trace authorization-model --gaps`, `tg trace differential-oracle --gaps`; close every gap.
  - **Spec:** every requirement is implemented and every scenario is verified or indexed as proven.
  - **Proof:** n/a. Evidence: empty gap reports.
  - **Verify:** `tg check && tg ontology check && tg trace authorization-model --gaps && tg trace differential-oracle --gaps` → exit 0 and no gaps listed.

## 9. Final gate

- [x] 9.1 `openspec validate m0-authz-model --strict` passes.
  - **Spec:** OpenSpec format of this change.
  - **Proof:** n/a.
  - **Verify:** `openspec validate m0-authz-model --strict` → "Change 'm0-authz-model' is valid".
- [x] 9.2 `scripts/ci.sh` green on macOS arm64 and Linux x86_64, including `lake exe policy-check --change m0-authz-model --strict` and the full oracle with no expired deviation.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]] for this change.
  - **Proof:** the union of group 4 (proofs) and group 7 (refinement).
  - **Verify:** the CI workflow → green on both runners; `scripts/ci.sh` locally → exit 0.
- [x] 9.3 Set ADR 0019 to `accepted` and update `tg.md/decisions.md` accordingly.
  - **Spec:** ADR 0019 front matter `status: accepted`. The `[[decisions#Relay grants]]` section is unchanged apart from its status.
  - **Proof:** n/a (decision record).
  - **Verify:** `grep -c '^status: accepted' docs/adr/0019-*.md` → `1`; `tg check` → pass.
