# Tasks

## 1. Prerequisites

- [x] 1.1 Confirm `m2-relay-relationships` and `m2-tsp-identity` are archived; the Rust tasks use the tenant pool, `Tenant::subscribe` and the TSP facade.
  - **Spec:** proposal "M2 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m2-relay-relationships openspec/changes/archive/*-m2-tsp-identity` → two directories.

- [x] 1.2 Confirm the tiramemsu pin `67d546c` (v0.15.1, P11 leases) is still the workspace pin; no new PREREQUISITE is needed.
  - **Spec:** design "Pins"; product-spec task 2.2.
  - **Proof:** n/a (ordinary).
  - **Verify:** `grep 67d546c Cargo.toml` → one match; `scripts/pin-check` → ok.


## 2. Lean model (`Credenza.Mailbox`)

- [x] 2.1 `lean/src/Credenza/Mailbox/Types.lean`: `Kind`, `Retention`, `Entry`, `Lease` (with `grant`), `PullFilter`, `Refusal`, `Box` (with `unfetchedTtl`), `Arrival`, `AckTarget`, `Op`, `Reply`, with `DecidableEq` and JSON codecs for the oracle. As built: the field is `isOpaque` and the filter predicate `filterMatches`, because `opaque` and `matches` are Lean keywords; the JSON codecs live in the oracle shell (`tools/Oracle/Json.lean`, task 4.1) like every other kind's.
  - **Spec:** design "Capability model".
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.

- [x] 2.2 `Credenza/Mailbox/Apply.lean`: `mayPull`, `mayAck`, `matches`, `chainRevoked`, `leaseLive`, `leasedByOther`, `hasReply`, `hasTimeout`, and `apply` for `arrive`, `pull`, `ack`, `claim` and `release`. As built: `claim` with `min d maxLease = 0` replies `error "invalid-lease"` (tiramemsu rejects a lease that ends at its claim), and `deadlinePassed` is the shared deadline test.
  - **Spec:** design D1–D8, D10.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.

- [x] 2.3 `Credenza/Mailbox/Tick.lean`: `apply` for `tick` (earliest expired request, ttl expiry, unfetched opaque expiry), `EarliestExpired`, `subscriptionDeliveries` and `Wf`. As built: `subscriptionDeliveries` takes the subscription's cursor and filter.
  - **Spec:** design D6, D9, D11.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.

- [x] 2.4 Add `Credenza.Mailbox` to `lean/policy/verified-modules.txt`, a `#guard` test in `CredenzaTests` for each scenario that is neither `Machine-checked` nor `Differential`, and the 16 `mailbox` entries to `lean/policy/theorem-index.toml` under their exact requirement names. As built: 32 `#guard`s in `CredenzaTests/Mailbox/ScenarioTest.lean`.
  - **Spec:** [[openspec:proof-policy#Verified modules are designated and total]]; [[openspec:proof-policy#Theorem index for proven requirements]].
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check --change m2-mailbox)` → `0 violation(s)`, with every mailbox theorem pending.


## 3. Proofs (`CredenzaProofs.Mailbox`)

- [x] 3.1 Prove `seq_is_tx`, `wf_preserved`.
  - **Spec:** [[openspec:mailbox#The mailbox sequence is the transaction number]] (its `Machine-checked` scenario)
  - **Proof:** `seq_is_tx`; `wf_preserved` for every `Op` constructor (split per constructor if it exceeds half a day), axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.2 Prove `arrive_exactly_once`, `entries_never_removed`.
  - **Spec:** [[openspec:mailbox#Every accepted arrival has exactly one entry]] (its `Machine-checked` scenario)
  - **Proof:** `arrive_exactly_once`, `entries_never_removed`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.3 Prove `duplicate_existing`.
  - **Spec:** [[openspec:mailbox#Duplicate arrivals are idempotent]] (its `Machine-checked` scenario)
  - **Proof:** `duplicate_existing`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.4 Prove `fifo_per_sender`.
  - **Spec:** [[openspec:mailbox#Order is FIFO per sender only]] (its `Machine-checked` scenario)
  - **Proof:** `fifo_per_sender`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.5 Prove `pull_spec`, `pull_no_mutation`.
  - **Spec:** [[openspec:mailbox#Pull returns visible entries after the cursor]] (its `Machine-checked` scenario)
  - **Proof:** `pull_spec`, `pull_no_mutation`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.6 Prove `pull_no_gap`.
  - **Spec:** [[openspec:mailbox#Paging from the last sequence loses nothing]] (its `Machine-checked` scenario)
  - **Proof:** `pull_no_gap`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.7 Prove `ack_until_ack_releases_blob`, `ack_requires_permission`, `ack_idempotent`.
  - **Spec:** [[openspec:mailbox#Ack keeps the receipt and applies retention]] (its `Machine-checked` scenario)
  - **Proof:** `ack_until_ack_releases_blob`, `ack_requires_permission`, `ack_idempotent`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.8 Prove `ack_upto_exact`.
  - **Spec:** [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack]] (its `Machine-checked` scenario)
  - **Proof:** `ack_upto_exact`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.9 Prove `claim_exclusive`, `claim_after_expiry`, `lease_bounded`, `lease_no_history`.
  - **Spec:** [[openspec:mailbox#Leases are exclusive and expire at node time]] (its `Machine-checked` scenario)
  - **Proof:** `claim_exclusive`, `claim_after_expiry`, `lease_bounded`, `lease_no_history`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.10 Prove `revoked_lease_not_live`, `claim_after_revocation`.
  - **Spec:** [[openspec:mailbox#Leases end when their grant is revoked]] (its `Machine-checked` scenario)
  - **Proof:** `revoked_lease_not_live`, `claim_after_revocation`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.11 Prove `tick_times_out`, `timeout_once`.
  - **Spec:** [[openspec:mailbox#Requests time out at their deadline]] (its `Machine-checked` scenario)
  - **Proof:** `tick_times_out`, `timeout_once`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.12 Prove `late_reply_refused`, `reply_unknown_refused`.
  - **Spec:** [[openspec:mailbox#Late and unmatched replies are refused]] (its `Machine-checked` scenario)
  - **Proof:** `late_reply_refused`, `reply_unknown_refused`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.13 Prove `refused_no_entry`.
  - **Spec:** [[openspec:mailbox#Refused arrivals get a receipt but no entry]] (its `Machine-checked` scenario)
  - **Proof:** `refused_no_entry`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.14 Prove `revoked_pull_empty`, `subscription_sound`.
  - **Spec:** [[openspec:mailbox#Subscriptions end when their grant is revoked]] (its `Machine-checked` scenario)
  - **Proof:** `revoked_pull_empty`, `subscription_sound`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.15 Prove `relay_owner_custody_opaque`, `opaque_only_owner`.
  - **Spec:** [[openspec:mailbox#Owner-custody entries stay opaque on the relay]] (its `Machine-checked` scenario)
  - **Proof:** `relay_owner_custody_opaque`, `opaque_only_owner`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.

- [x] 3.16 Prove `unfetched_blob_expires`, `unfetched_blob_kept`.
  - **Spec:** [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]] (its `Machine-checked` scenario)
  - **Proof:** `unfetched_blob_expires`, `unfetched_blob_kept`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-mailbox)` → no pending theorem for this requirement.


## 4. Oracle (Lean side)

- [x] 4.1 Register `mailbox-trace` in `lean/oracle/kinds.toml` with the buckets of the design (`op:`, `reply:`, `error:`, `host:`, `filter:`), and add its Lean evaluator to `cz-oracle`. As built: the case is `{state, box, ops}` and the result `{replies, box}`; an operation's node time is encoded as `at`, because `t` is the constructor tag. The buckets are `op:`, `reply:`, `error:`, `refused:`, `revoked:pull|lease`, `host:` and `filter:`. A trace has no subscription, so `revoked:` stands for the `grant-revoked` rule.
  - **Spec:** design "Capability model" Oracle; [[openspec:differential-oracle#Shared case format]].
  - **Proof:** the evaluator is `apply`, proven in group 3.
  - **Verify:** `(cd lean && lake build cz-oracle)` → success.

- [x] 4.2 Lean `Gen` and the fixed corpus `lean/oracle/cases/mailbox/*.jsonl`, covering every reply constructor and every error rule (`sequence-regression`, `ack-not-permitted`, `lease-held`, `reply-after-timeout`, `reply-unknown-request`, `grant-revoked`). As built: 68 hand-written cases in `tools/Oracle/MailboxScenarios.lean` (`--emit-corpus mailbox`), at least one per scenario of the spec. As in the relationships corpus, a `Machine-checked` or `Differential` scenario gets a representative trace of its property, and "Revocation during a subscription" is a pull before and a pull after the revocation. There is no Lean generator: generated cases come from the Rust strategies (6.1). `--check` passes 68/68, `--self-test` passes (297 scenarios), and the Rust classifier (`mb_buckets`) finds all 31 buckets filled by the corpus. `grant-revoked` is the `revoked:pull` and `revoked:lease` buckets (4.1).
  - **Spec:** each `Differential` scenario of `mailbox`.
  - **Proof:** n/a (corpus).
  - **Verify:** `(cd lean && lake exe cz-oracle --check oracle/cases/mailbox)` → every case passes and every bucket is filled.


## 5. Rust

- [ ] 5.1 Create the crate `cz-mailbox` (`forbid(unsafe_code)`, no I/O, wasm32): types one-to-one with Lean, `PullFilter`, and `Mailbox::apply(&State, Op) -> Reply` over an `&OwnerStore` and the tenant writer.
  - **Spec:** design "Rust shape", D1.
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo build --locked -p cz-mailbox --target wasm32-unknown-unknown` → ok; `scripts/feature-check` → ok.

- [ ] 5.2 Entries from receipts: `entries_after(cursor, filter)` reads admitted and receipt-only receipts by transaction number, with `kind`, `sender`, `record`, `custody`, `opaque`, `retention`, `deadline`, `acked` and `blob`.
  - **Spec:** design D2; [[openspec:mailbox#The mailbox sequence is the transaction number]]; [[openspec:mailbox#Every accepted arrival has exactly one entry]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox entries` → ok.

- [ ] 5.3 Arrival hook in `cz-ingest`: return the transaction number, reply `existing <seq>` for a known hash before routing, reject `tx ≤ last` with `sequence-regression`, and write refusal receipts outside the sequence (including `reply-after-timeout` and `reply-unknown-request`).
  - **Spec:** [[openspec:mailbox#Duplicate arrivals are idempotent]]; [[openspec:mailbox#Late and unmatched replies are refused]]; [[openspec:mailbox#Refused arrivals get a receipt but no entry]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-ingest mailbox_arrival` → ok.

- [ ] 5.4 `pull` with `PullFilter` after `mayPull` (`visible`, grant start unless `history`), owner sees all, opaque entries only for the owner; no write.
  - **Spec:** design D4, D5; [[openspec:mailbox#Pull returns visible entries after the cursor]]; [[openspec:mailbox#Paging from the last sequence loses nothing]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox pull` → ok.

- [ ] 5.5 `ack` of one entry and `upTo n`: `mayAck` with `process`, skip entries leased live by another holder, write `urn:cz:p:acked`, then release the blob for `until-ack` and opaque entries after the commit (`cz-store`).
  - **Spec:** design D3, D10; [[openspec:mailbox#Ack keeps the receipt and applies retention]]; [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox ack` → ok.

- [ ] 5.6 Entry leases: `claim`, renew and `release` on `(urn:cz:mailbox:leases, <hash IRI>)` with holder `urn:cz:grant:<id>` or the owner VID, capped at `maxLease`; before claiming or acking, release a holder whose grant chain is revoked at `t`.
  - **Spec:** design D7, D8; [[openspec:mailbox#Leases are exclusive and expire at node time]]; [[openspec:mailbox#Leases end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox lease` → ok.

- [ ] 5.7 Revocation hygiene in `cz-ingest`: ingesting a revocation releases the entry leases held under the revoked grant and the grants below it, in the revocation's transaction.
  - **Spec:** design D8; [[openspec:mailbox#Leases end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-ingest revocation_releases_leases` → ok.

- [ ] 5.8 `tick`: the earliest expired, unanswered request gets one `timedOut` entry in the transaction that writes `urn:cz:p:timedOut`; ttl entries lose their blob at `until`; on the relay, unacked opaque entries lose theirs at `addedAt + unfetchedTtl`.
  - **Spec:** design D6, D11; [[openspec:mailbox#Requests time out at their deadline]]; [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox tick` → ok.

- [ ] 5.9 `subscribe_from(cursor, filter)`: re-run `pull` after each commit, check `mayPull` at each entry's node time, close with `grant-revoked` when the grant's chain is revoked.
  - **Spec:** design D9; [[openspec:mailbox#Subscriptions end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox subscribe` → ok.

- [ ] 5.10 Relay host: opacity for owner-custody entries, the `unfetchedTtl` setting (default 30 days, 1 to 365, refused outside), a tick per open tenant and on open, and `subscribe` holding a `Tenant::subscribe` lease for the stream's life.
  - **Spec:** design D9, D11, "Rust shape"; [[openspec:mailbox#Owner-custody entries stay opaque on the relay]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p credenza-relay mailbox` → ok.

- [ ] 5.11 The mailbox operations as Credenza TSP payload operations (`pull`, `ack`, `claim`, `release`, `subscribe`) from owner and agent VIDs, on the core and the relay.
  - **Spec:** design "Rust shape"; tsp-messaging.
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-core mailbox_ops` → ok.


## 6. Differential

- [x] 6.1 Rust side of `mailbox-trace` in `cz-oracle`, with the proptest generators of the design (three senders, two agents with generated grants and chains, revocations including lease holders', both hosts and custodies, skipping transaction numbers, times near deadlines, lease expiries and `addedAt + unfetchedTtl`, generated filters, replayed arrivals). As built:
  - `cz-model::mailbox` holds the serde mirrors, `CaseBody`/`CaseResult::MailboxTrace` the case and result, and the runner calls `cz_mailbox::run`.
  - `mb_gen::trace_body` starts each trace with one to three seed arrivals, some of them requests with deadlines, so later operations have entries to act on. In 30% of traces it adds a contention pair: agent A claims `h0` under `gA` or the depth-2 `aDeep`, and the owner or agent B claims it last. Revocations of leaves and chain links fall inside the trace's time span, and `replayed` delivers every arrival twice.
  - `mb_buckets::trace` classifies each case by replaying it with the Rust model.
  - 6,000 cases (`ORACLE_MAILBOX_CASES`) run in about 3 s: every case agrees and all 31 buckets are filled, also at 500 cases.
  - **Spec:** each `Differential` scenario of `mailbox`.
  - **Proof:** agreement with the proven model.
  - **Verify:** `cargo test --locked -p cz-oracle --test mailbox` → every case agrees and every bucket is filled.

- [ ] 6.2 End to end on the relay: two agents compete for one owner's entries; one agent's grant is revoked mid-lease and the other claims at once; an owner never fetches an opaque entry and its blob expires after `unfetchedTtl`; a request times out and its late reply is refused.
  - **Spec:** design "Evidence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay --test mailbox_e2e` → ok.


## 7. API and bindings

- [ ] 7.1 Expose `mailbox_pull(cursor, filter, limit)`, `mailbox_ack`, `mailbox_claim`, `mailbox_release` and `mailbox_subscribe` through the `credenza` facade; regenerate the bindings, the API manifest and the conformance corpus cases.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.


## 8. Annotations

- [ ] 8.1 Annotate the code implementing each `mailbox` requirement with `@tg: implements:: [[openspec:mailbox#<Requirement>]]` on the line above the function or type.
  - **Spec:** the 16 carved `mailbox` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace mailbox` → every requirement implemented.

- [ ] 8.2 Annotate each scenario's test with `@tg: verifies:: [[openspec:mailbox#<Requirement>#<Scenario>]]` directly above it: Rust tests for ordinary scenarios, the oracle test for `Differential` scenarios, the theorem-index entries for `Machine-checked` scenarios.
  - **Spec:** every scenario of `mailbox`.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace mailbox --gaps` → no gap.


## 9. Docs and typed graph

- [ ] 9.1 Record D1–D12 as `type: Decision` sections in a new `tg.md/decisions-mailbox.md`, with their `motivated_by::` edges and rejected options, and the lease constraint (tiramemsu leases carry no value) as a `type: Constraint` section with `constrains::` edges to the two lease requirements.
  - **Spec:** design "Decisions", "Context".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agree.

- [ ] 9.2 Add a `Mailbox` section to `tg.md/architecture.md` with `cites::` edges to the decisions, list `mailbox` in its `openspec:` frontmatter, and update `tg.md/glossary.md` (`Mailbox entry`, `Mailbox sequence`, `Lease`, new `Pull filter`).
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed.


## 10. Final gate

- [ ] 10.1 `openspec validate m2-mailbox --strict`, `scripts/carve-check m2-mailbox` and `scripts/spec-lean-consistency m2-mailbox` pass.
  - **Spec:** product-spec task 3.6.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)` / `missing=0`.

- [ ] 10.2 `lake exe policy-check --change m2-mailbox --strict` passes, with every mailbox theorem proven.
  - **Spec:** design D12.
  - **Proof:** all 30 theorems.
  - **Verify:** exit 0 with no pending mailbox entry.

- [ ] 10.3 `tg check`, `tg ontology check` and `tg trace mailbox --gaps` pass, and every gap they report is closed.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** all three clean.

- [ ] 10.4 `scripts/ci.sh` (fmt, clippy `-D warnings`, test, deny, wasm32 build of the core crates, `lake build`, policy-check, oracle) is green on macOS arm64 and Linux x86_64, and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh` → `ci: all gates passed`; the GitHub run is green.


## Workflow follow-up

- Archive `m2-mailbox`, syncing `mailbox` into `openspec/specs/`; then product-spec task 3.6 is done and M2 is complete.
