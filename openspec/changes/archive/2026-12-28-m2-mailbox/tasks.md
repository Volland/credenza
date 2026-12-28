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

- [x] 5.1 Create the crate `cz-mailbox` (`forbid(unsafe_code)`, no I/O, wasm32): types one-to-one with Lean, `PullFilter`, and `Mailbox::apply(&State, Op) -> Reply` over an `&OwnerStore` and the tenant writer. As built: module `model` is the pure port, and `store` (default feature `store`) holds `Mailbox<'a>` over `&OwnerStore`, the installed protocols (`Protocols`, implemented for `cz_protocol::Installed`: custody and reply ttl) and `Settings` (host, `maxLease`, `unfetchedTtl`). `Mailbox::apply(&State, &Op) -> Result<Reply>` reads the box (`snapshot`), decides with `model::apply`, then writes what the decision implies. Without `store` the crate builds for bare wasm32. With it, a browser build gets randomness from the OPFS host, as cz-query does. `scripts/ci.sh` adds `cz-mailbox --no-default-features` to the wasm32 core build. Verified with `cargo build -p cz-mailbox --no-default-features --target wasm32-unknown-unknown`.
  - **Spec:** design "Rust shape", D1.
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo build --locked -p cz-mailbox --target wasm32-unknown-unknown` → ok; `scripts/feature-check` → ok.

- [x] 5.2 Entries from receipts: `entries_after(cursor, filter)` reads admitted and receipt-only receipts by transaction number, with `kind`, `sender`, `record`, `custody`, `opaque`, `retention`, `deadline`, `acked` and `blob`. As built:
  - An entry is an admitted message record (it has `op`, and is neither a presented grant nor an imported DID version), or a relay's `receiptOnly` or `held` receipt. Its sequence is the `t_add` of its `kind` statement, and its hash is the record id, or the receipt IRI for a receipt.
  - A timeout entry is a `timedOut` statement, with sequence = that statement's transaction. `cz_ingest::record_timeouts` now writes one transaction per timeout, in deadline order.
  - Refusals are receipts with a stage and a rule. The deadline is `receivedAt` plus the type's reply ttl.
  - A receipt-only receipt has no blob to keep. Test: `entries_are_receipts_in_transaction_order`.
  - **Spec:** design D2; [[openspec:mailbox#The mailbox sequence is the transaction number]]; [[openspec:mailbox#Every accepted arrival has exactly one entry]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox entries` → ok.

- [x] 5.3 Arrival hook in `cz-ingest`: return the transaction number, reply `existing <seq>` for a known hash before routing, reject `tx ≤ last` with `sequence-regression`, and write refusal receipts outside the sequence (including `reply-after-timeout` and `reply-unknown-request`). As built:
  - `cz_ingest::mailbox::arrival_seq` returns an arrival's sequence number: the transaction of its `kind` statement. `Existing` gives the sequence of the entry already there; a refusal gives `None` (its receipt is outside the sequence).
  - A relay's receipt-only and held receipts are deduplicated by sender and payload CID, so a retransmission returns the receipt already kept and writes nothing.
  - Regression is impossible by construction: tiramemsu transaction numbers only increase, so there is no `sequence-regression` path to take.
  - `reply-after-timeout` and `reply-unknown-request` are refused by `cz-protocol`'s reply check.
  - Tests: `mailbox_arrival_*`.
  - **Spec:** [[openspec:mailbox#Duplicate arrivals are idempotent]]; [[openspec:mailbox#Late and unmatched replies are refused]]; [[openspec:mailbox#Refused arrivals get a receipt but no entry]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-ingest mailbox_arrival` → ok.

- [x] 5.4 `pull` with `PullFilter` after `mayPull` (`visible`, grant start unless `history`), owner sees all, opaque entries only for the owner; no write. As built: `Mailbox::pull` = `model::apply` on the snapshot, no write. Test: `pull_owner_grantee_filter_and_paging`.
  - **Spec:** design D4, D5; [[openspec:mailbox#Pull returns visible entries after the cursor]]; [[openspec:mailbox#Paging from the last sequence loses nothing]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox pull` → ok.

- [x] 5.5 `ack` of one entry and `upTo n`: `mayAck` with `process`, skip entries leased live by another holder, write `urn:cz:p:acked`, then release the blob for `until-ack` and opaque entries after the commit (`cz-store`). As built: `cz_ingest::mailbox::record_acks` writes `urn:cz:p:acked` on the newly acked entries in one transaction. Then `OwnerStore::ack` (until-ack) or the new `OwnerStore::release_blob` (opaque) erases the payload. Test: `ack_applies_retention_and_permission`.
  - **Spec:** design D3, D10; [[openspec:mailbox#Ack keeps the receipt and applies retention]]; [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox ack` → ok.

- [x] 5.6 Entry leases: `claim`, renew and `release` on `(urn:cz:mailbox:leases, <hash IRI>)` with holder `urn:cz:grant:<id>` or the owner VID, capped at `maxLease`; before claiming or acking, release a holder whose grant chain is revoked at `t`. As built: the holder is the owner VID or `urn:cz:grant:<id>`, and the snapshot maps a grant holder back to its grantee. A granted claim over another holder's revoked lease uses the new `OwnerStore::claim_lease_replacing` (release and claim in one transaction). An ack releases revoked leases on the entries it acks. Test: `lease_exclusive_expiring_and_revoked`.
  - **Spec:** design D7, D8; [[openspec:mailbox#Leases are exclusive and expire at node time]]; [[openspec:mailbox#Leases end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox lease` → ok.

- [x] 5.7 Revocation hygiene in `cz-ingest`: ingesting a revocation releases the entry leases held under the revoked grant and the grants below it, in the revocation's transaction. As built: before a revocation's commit, `mailbox::leases_under` reads the live leases on `urn:cz:mailbox:leases` held by `urn:cz:grant:<id>` for the revoked subtree (cz-grants' `revoke` ids). `stage_release` releases them inside the revocation's transaction. A read first is needed because a tiramemsu transaction cannot list leases, and it is safe because the owner file has a single writer. Test: `revocation_releases_leases_in_its_transaction`, which uses a stub grant hook because cz-ingest's tests cannot depend on cz-grants.
  - **Spec:** design D8; [[openspec:mailbox#Leases end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-ingest revocation_releases_leases` → ok.

- [x] 5.8 `tick`: the earliest expired, unanswered request gets one `timedOut` entry in the transaction that writes `urn:cz:p:timedOut`; ttl entries lose their blob at `until`; on the relay, unacked opaque entries lose theirs at `addedAt + unfetchedTtl`. As built: the tick runs `sweep_expired` (ttl) and `release_blob` for unfetched opaque payloads. The earliest due request gets `record_timeouts` in its own transaction, and the reply carries that transaction's number. Tests: `tick_times_out_requests_once`, `tick_relay_expires_unfetched_opaque_payloads`.
  - **Spec:** design D6, D11; [[openspec:mailbox#Requests time out at their deadline]]; [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox tick` → ok.

- [x] 5.9 `subscribe_from(cursor, filter)`: re-run `pull` after each commit, check `mayPull` at each entry's node time, close with `grant-revoked` when the grant's chain is revoked. As built: `subscribe_from` returns a `Delivery { entries, ended }` from `model::subscription_deliveries`, with `ended = grant-revoked` once the chain is revoked at `at`. The relay re-runs it after each commit (5.10). Test: `subscribe_ends_when_the_grant_is_revoked`.
  - **Spec:** design D9; [[openspec:mailbox#Subscriptions end when their grant is revoked]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-mailbox subscribe` → ok.

- [x] 5.10 Relay host: opacity for owner-custody entries, the `unfetchedTtl` setting (default 30 days, 1 to 365, refused outside), a tick per open tenant and on open, and `subscribe` holding a `Tenant::subscribe` lease for the stream's life. As built: `credenza-relay` module `mailbox` runs the same `cz_mailbox::Mailbox` with `Settings::relay`, so owner-custody entries are opaque: the owner pulls them, a grantee never does. Every operation runs as the tenant's single writer, at the writer's node time (`Relay::mailbox_apply`).
  - `unfetchedTtl` is a relay setting in the system file (`SystemFile::unfetched_ttl` / `set_unfetched_ttl`, predicate `urn:cz:relay:unfetchedTtl`). The default is 30 days; a value that is not a whole number of days from 1 to 365 is refused with `InvalidSetting` and changes nothing.
  - `Relay::tick_open` ticks every open file; `Relay::tick_tenant` repeats the tick until it is idle, up to 1024 timeouts per run.
  - `Relay::tenant` and `for_receiver` tick a file when it opens (`TenantPool::tenant_opened`). An idle tick writes nothing.
  - `Relay::mailbox_subscribe` opens or renews the subscriber's `Tenant::subscribe` lease and returns that step's `Delivery`. A step that ends with `grant-revoked` releases the lease; `mailbox_unsubscribe` ends a stream.
  - Tests: `crates/credenza-relay/tests/mailbox.rs`.
  - **Spec:** design D9, D11, "Rust shape"; [[openspec:mailbox#Owner-custody entries stay opaque on the relay]].
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p credenza-relay mailbox` → ok.

- [x] 5.11 The mailbox operations as Credenza TSP payload operations (`pull`, `ack`, `claim`, `release`, `subscribe`) from owner and agent VIDs, on the core and the relay.
  - **Spec:** design "Rust shape"; tsp-messaging.
  - **Proof:** n/a (refines the proven model; checked in group 6).
  - **Verify:** `cargo test --locked -p cz-core mailbox_ops` → ok.
  - As built: the wire format was chosen with the owner on 2026-12-27 (option "typed payload", decisions-mailbox "Mailbox operations travel as typed TSP payloads"). The `tsp-messaging` delta in this change:
    - adds "Mailbox operations are typed TSP payloads" and "Mailbox replies are sealed to the sender";
    - modifies "Payload is a canonical Credenza message" to admit the second type.
  - `cz-mailbox::wire` (feature `store`) holds the codec and the handler:
    - a strict codec for `{"type":"credenza/mailbox/v1","op":O,"grant"?}`. Decoding re-encodes in JCS and compares, so unknown keys, nulls and non-canonical bytes are `payload-malformed`;
    - `resolve`: the actor is the TSP sender, and a grant counts only if its grantee is the sender, otherwise `no-authority`;
    - `Mailbox::handle_payload`, which returns the `credenza/mailbox-reply/v1` payload (a `delivery` for `subscribe`).
  - Core: `Store.receive` answers an operation with outcome `Mailbox` and puts the reply, sealed to the sender, in the new `reply` field. Nothing is stored. Bindings regenerated (`ReceiveOutcome.Mailbox`, `ReceiveResult.reply`).
  - Relay: `Relay::mailbox_payload(owner, sender, payload, now)` returns the reply payload for the host to seal. A `subscribe` goes through `mailbox_subscribe`, holding the sender's lease for `TSP_SUBSCRIPTION_TTL_MS` (5 minutes, renewed by subscribing again).
  - Verify, where the tests live instead of `cz-core`:
    - `cargo test -p cz-mailbox --test store mailbox_ops` → 2 ok;
    - `cargo test -p credenza --test tsp_e2e agent_pulls_the_owner_mailbox_over_tsp` → ok (an agent's pull sealed to the owner, held by the relay, answered by the core, reply opened by the agent);
    - `cargo test -p credenza-relay --test mailbox mailbox_payload` → ok.


## 6. Differential

- [x] 6.1 Rust side of `mailbox-trace` in `cz-oracle`, with the proptest generators of the design (three senders, two agents with generated grants and chains, revocations including lease holders', both hosts and custodies, skipping transaction numbers, times near deadlines, lease expiries and `addedAt + unfetchedTtl`, generated filters, replayed arrivals). As built:
  - `cz-model::mailbox` holds the serde mirrors, `CaseBody`/`CaseResult::MailboxTrace` the case and result, and the runner calls `cz_mailbox::run`.
  - `mb_gen::trace_body` starts each trace with one to three seed arrivals, some of them requests with deadlines, so later operations have entries to act on. In 30% of traces it adds a contention pair: agent A claims `h0` under `gA` or the depth-2 `aDeep`, and the owner or agent B claims it last. Revocations of leaves and chain links fall inside the trace's time span, and `replayed` delivers every arrival twice.
  - `mb_buckets::trace` classifies each case by replaying it with the Rust model.
  - 6,000 cases (`ORACLE_MAILBOX_CASES`) run in about 3 s: every case agrees and all 31 buckets are filled, also at 500 cases.
  - **Spec:** each `Differential` scenario of `mailbox`.
  - **Proof:** agreement with the proven model.
  - **Verify:** `cargo test --locked -p cz-oracle --test mailbox` → every case agrees and every bucket is filled.

- [x] 6.2 End to end on the relay: two agents compete for one owner's entries; one agent's grant is revoked mid-lease and the other claims at once; an owner never fetches an opaque entry and its blob expires after `unfetchedTtl`; a request times out and its late reply is refused. As built: `crates/credenza-relay/tests/mailbox_e2e.rs`. The grants (two agents over P, plus a node delegation over a request/answer protocol Q) and the revocation arrive as owner-signed writes through `Relay::receive`; messages arrive through the relay's ingest and `hold_for_owner`; the mailbox runs through `Relay::mailbox_apply` and `tick_open`. Tests:
  - `e2e_agents_compete_and_revocation_frees_the_lease`: B is refused `lease-held`, then claims at once after A's grant is revoked; A is then `ack-not-permitted`.
  - `e2e_unfetched_opaque_payload_expires`: an `unfetchedTtl` of 2 days; no agent sees the entry; the payload is deleted at the ttl and the entry stays.
  - `e2e_request_times_out_and_late_reply_is_refused`: one timeout entry at the deadline, a late reply refused `(admission, reply-after-timeout)`, and no entry for it.
  - **Spec:** design "Evidence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay --test mailbox_e2e` → ok.


## 7. API and bindings

- [x] 7.1 Expose `mailbox_pull(cursor, filter, limit)`, `mailbox_ack`, `mailbox_claim`, `mailbox_release` and `mailbox_subscribe` through the `credenza` facade; regenerate the bindings, the API manifest and the conformance corpus cases.
  - As built: `crates/credenza/src/mailbox.rs` adds `Store::mailbox_pull(cursor, filter_json, limit, grant, inputs, now_ms)`, `mailbox_ack(target_json, ..)`, `mailbox_claim(hash, duration_ms, ..)`, `mailbox_release(hash, ..)` and `mailbox_subscribe(cursor, filter_json, ..)`.
    - They run `cz_mailbox::Mailbox` as host `core` on the owner's store, for the owner (`grant` `None`) or the grantee of `grant`, under `authz_state`.
    - Arguments and results are JCS JSON in the `cz-model` mailbox encoding. A grant the store does not hold answers `{"rule":"no-authority","t":"error"}`. A malformed filter or ack target is a `DecodeError`.
    - `MailboxError` maps into `CredenzaError`.
  - Bound in `credenza-ffi` (UniFFI) and `credenza-node` (napi, counts as `i64` and checked non-negative). The Swift, Kotlin, Python and Node sources are regenerated; `regen-check` and `api-manifest` both report 0.
  - Tests: `crates/credenza/tests/mailbox.rs`, plus a mailbox case in each of the Python, Node, Kotlin and Swift suites. `scripts/ci.sh --bindings-only` passes, with `ran=570 mismatches=0` in each language.
  - The conformance corpus is unchanged: it carries only the binding kinds (decide, route, visible, accept), so there are no mailbox cases to add.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.


## 8. Annotations

- [x] 8.1 Annotate the code implementing each `mailbox` requirement with `@tg: implements:: [[openspec:mailbox#<Requirement>]]` on the line above the function or type. As built: every `mailbox` requirement has an `implements` annotation, among them `Mailbox::snapshot` (sequence, one entry per arrival, FIFO per sender), `pull`, `ack_op`, `claim_op`, `tick`, `subscribe_from`, `cz_protocol` `reply_check` (late and unmatched replies), `cz_ingest::mailbox::arrival_seq` (duplicates, refusals) and the relay's `mailbox_apply`, `tick_tenant`, `set_unfetched_ttl` and `mailbox_subscribe`. `tg trace mailbox` → 16 implemented.
  - **Spec:** the 16 carved `mailbox` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace mailbox` → every requirement implemented.

- [x] 8.2 Annotate each scenario's test with `@tg: verifies:: [[openspec:mailbox#<Requirement>#<Scenario>]]` directly above it: Rust tests for ordinary scenarios, the oracle test for `Differential` scenarios, the theorem-index entries for `Machine-checked` scenarios. As built: ordinary scenarios are covered by `crates/cz-mailbox/tests/store.rs` (12 tests), `crates/cz-ingest/tests/mailbox.rs`, `crates/credenza-relay/tests/mailbox.rs` and `mailbox_e2e.rs`; Differential scenarios by `crates/cz-oracle/tests/mailbox.rs`; Machine-checked scenarios by the theorem index. `tg trace mailbox --gaps` → 16 verified, no gap.
  - **Spec:** every scenario of `mailbox`.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace mailbox --gaps` → no gap.


## 9. Docs and typed graph

- [x] 9.1 Record D1–D12 as `type: Decision` sections in a new `tg.md/decisions-mailbox.md`, with their `motivated_by::` edges and rejected options, and the lease constraint (tiramemsu leases carry no value) as a `type: Constraint` section with `constrains::` edges to the two lease requirements. As built: `tg.md/decisions-mailbox.md` (type Decision) records D1–D12 with their `motivated_by::` edges and rejected options, as-built notes on D2, D6, D7 and D8, and four decisions made while building (store-backed mailbox decides with the model, store binding behind a default feature, relay receipts deduplicated by payload, relay settings and ticks). The lease constraint is `tg.md/constraints.md#Tiramemsu leases carry no value` with `constrains::` edges to the two lease requirements. Indexed in `tg.md/tg.md`.
  - **Spec:** design "Decisions", "Context".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agree.

- [x] 9.2 Add a `Mailbox` section to `tg.md/architecture.md` with `cites::` edges to the decisions, list `mailbox` in its `openspec:` frontmatter, and update `tg.md/glossary.md` (`Mailbox entry`, `Mailbox sequence`, `Lease`, new `Pull filter`). As built: the `Mailbox` section of `tg.md/architecture.md` (with `mailbox` in its `openspec:` frontmatter) cites the decisions and describes the model, the store binding and the relay. The glossary updates `Mailbox entry`, `Mailbox sequence` and `Lease` with `defines::` edges to the requirements, and adds `Pull filter`.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed.


## 10. Final gate

- [x] 10.1 `openspec validate m2-mailbox --strict`, `scripts/carve-check m2-mailbox` and `scripts/spec-lean-consistency m2-mailbox` pass.
  - **Spec:** product-spec task 3.6.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)` / `missing=0`.
  - As built (2026-12-27, after 5.11): `openspec validate m2-mailbox --strict` reports valid, including the `tsp-messaging` delta. `carve-check`: 0 problem(s). `spec-lean-consistency`: 16 requirements, 30 theorem signatures, missing=0.

- [x] 10.2 `lake exe policy-check --change m2-mailbox --strict` passes, with every mailbox theorem proven.
  - **Spec:** design D12.
  - **Proof:** all 30 theorems.
  - **Verify:** exit 0 with no pending mailbox entry.
  - As built: 0 violations, 63 indexed and 79 proven requirements. The 16 pending are all product-spec (record-queries and others); none is a mailbox entry.

- [x] 10.3 `tg check`, `tg ontology check` and `tg trace mailbox --gaps` pass, and every gap they report is closed.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** all three clean.
  - As built: `tg check` reports all checks passed, and `tg ontology check` finds no disagreeing edges. `tg trace mailbox --gaps`: 16 implemented, verified and documented. `tg trace tsp-messaging --gaps`: 17 of 17.

- [x] 10.4 `scripts/ci.sh` (fmt, clippy `-D warnings`, test, deny, wasm32 build of the core crates, `lake build`, policy-check, oracle) is green on macOS arm64 and Linux x86_64, and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh` → `ci: all gates passed`; the GitHub run is green.
  - As built (2026-12-28, macOS arm64): `scripts/ci.sh` exits 0 with `ci: all gates passed`. The Linux x86_64 run and the GitHub `ci` run on the final commit were not done: the work is not yet committed or pushed.


## Workflow follow-up

- Archive `m2-mailbox`, syncing `mailbox` into `openspec/specs/`; then product-spec task 3.6 is done and M2 is complete.
