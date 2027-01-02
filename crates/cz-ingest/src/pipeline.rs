//! `ingest`: one private function per pipeline step, in the fixed order of design D7.

use cz_crypto::accept::{Failure, accept_composite, accept_inbound};
use cz_crypto::composite::{CTX, Primitives, check_rfc10073, decode_composite_signature};
use cz_identity::PublicKey;
use cz_model::{
    Action, Cond, Decision, Host, Message as ModelMessage, Outcome, Policy, Rule, Stage, Strength,
    Witness,
};
use cz_store::tiramemsu::{self, ObjectId, Tx, Valid, Value};
use cz_store::{
    AssertIn, Cid, ItemKind, ItemWrite, NodeTime, OwnerStore, PartGraph, Refusal as StoreRefusal,
    Retention,
};
use serde_json::Value as Json;

use crate::decode::{Decoded, MAX_PAYLOAD_BYTES, SIGNING_PREFIX, decode_message};
use crate::did::{self, Stored};
use crate::grants::{self, Effect, GrantEntry, GrantHooks, HookHalt, HookMessage};
use crate::inputs::{
    AdmittedRecord, CompiledInputs, DecidedWrite, Envelope, FactError, Layer, MAX_SIZE_CEILING,
    TypeRules, Verified,
};
use crate::project::{self, CREDENTIAL_TYPES, JSONLD_TYPES, TypeContexts};
use crate::proofs::{self, ProofCheck, ProofEnv};
use crate::read::{self, iri};
use crate::rules::{Refusal, RefusalRule, stage_name};
use crate::state::{model_record, model_state};
use crate::{IngestError, IngestOutcome, LOCAL_SENDER, PREDICATE_ERROR, SignedMessage, vocab};
use cz_model::State;

/// Why the pipeline stopped: a refusal (written as a receipt) or a failure (nothing written).
enum Halt {
    Refuse(Refusal),
    Error(IngestError),
}

impl From<Refusal> for Halt {
    fn from(r: Refusal) -> Self {
        Halt::Refuse(r)
    }
}

impl From<RefusalRule> for Halt {
    fn from(r: RefusalRule) -> Self {
        Halt::Refuse(Refusal::by(r))
    }
}

impl From<IngestError> for Halt {
    fn from(e: IngestError) -> Self {
        Halt::Error(e)
    }
}

impl From<HookHalt> for Halt {
    fn from(h: HookHalt) -> Self {
        match h {
            HookHalt::Refuse(r) => Halt::Refuse(r),
            HookHalt::Error(e) => Halt::Error(e),
        }
    }
}

impl From<cz_store::StoreError> for Halt {
    fn from(e: cz_store::StoreError) -> Self {
        Halt::Error(IngestError::Store(e))
    }
}

type Step<T> = Result<T, Halt>;

/// Ingests one signed message at node time `now` (design D7): decode, bind data, verify the
/// author signature, `decide` (or `route` on a relay), verify issuer proofs, validate shapes, write
/// the blob and commit. A refusal at any step writes a receipt and nothing else; an admission
/// writes the record node, its layers, projection and cascade in one transaction. A message whose
/// record already exists is `Existing` and writes nothing; a refused message is evaluated afresh
/// on every delivery.
///
/// # Errors
///
/// A store failure or an injected crash; nothing of the message is then committed, apart from an
/// orphan blob.
// @tg: implements:: [[openspec:record-ingest#Ingest is the only write path]]
// @tg: implements:: [[openspec:record-ingest#Ingest is atomic]]
// @tg: implements:: [[openspec:record-ingest#Every refusal writes a receipt]]
// @tg: implements:: [[openspec:policy-records#Every refusal is recorded]] {note: "policy refusals included"}
pub fn ingest(
    store: &OwnerStore,
    signed: SignedMessage,
    inputs: &dyn CompiledInputs,
    now: NodeTime,
) -> Result<IngestOutcome, IngestError> {
    let mut sender = signed.sender.clone();
    match run(store, &signed, inputs, now, &mut sender) {
        Ok(o) => Ok(o),
        Err(Halt::Error(e)) => Err(e),
        Err(Halt::Refuse(r)) => {
            let sender = sender.as_deref().unwrap_or(LOCAL_SENDER);
            let receipt = store.write_refusal(&StoreRefusal {
                sender,
                payload: &signed.payload,
                received_at: now,
                stage: stage_name(r.stage),
                rule: &r.rule,
            })?;
            Ok(IngestOutcome::Refused {
                stage: r.stage,
                rule: r.rule,
                receipt,
                error: r.error,
            })
        }
    }
}

/// What an admitted message carries into the commit.
struct Admitted<'a> {
    decoded: &'a Decoded,
    sender: &'a str,
    now: NodeTime,
    author: AuthorCheck,
    witness: Witness,
    target: Option<Target>,
    rules: TypeRules,
    proofs: Option<ProofSet>,
    projection: Option<(Vec<oxrdf::Quad>, Valid)>,
    /// Grants presented with the message, to store as records, with their projections.
    presented: Vec<(GrantEntry, Vec<oxrdf::Quad>)>,
    /// What the grant hooks add to the record.
    effect: Effect,
    /// The `credenza:grants` protocol of the grant hooks, for presented grant records.
    grants_protocol: Option<crate::decode::ProtocolRef>,
    /// Layers from the inputs' write check.
    layers: Vec<Layer>,
}

fn run(
    store: &OwnerStore,
    signed: &SignedMessage,
    inputs: &dyn CompiledInputs,
    now: NodeTime,
    sender: &mut Option<String>,
) -> Step<IngestOutcome> {
    let d = decode(&signed.payload)?;
    if sender.is_none() {
        *sender = Some(d.message.author.clone());
    }
    let sender = sender.clone().unwrap_or_default();
    if existing(store, &cz_store::vocab::record_iri(&d.signed_cid))? {
        return Ok(IngestOutcome::Existing {
            record: d.signed_cid,
        });
    }
    bind_data(&d)?;
    let author = author_signature(store, &d, now)?;
    if author.ok
        && let Some(record) = same_message(store, &d)?
    {
        return Ok(IngestOutcome::Existing { record });
    }
    let m = model_message(&d, signed, &sender, now, author.ok);
    let envelope = Envelope {
        sender: &sender,
        author: &d.message.author,
        size: u64::try_from(signed.payload.len()).unwrap_or(u64::MAX),
        at: m.at,
    };
    let policy: Policy = inputs.policy().to_vec();
    let mut facts = inputs.facts().to_vec();
    facts.extend(
        inputs
            .envelope_facts(store, &envelope)
            .map_err(|e| predicate_refusal(&policy, &e))?,
    );
    // Admission rules naming payload predicates wait for the verified payload (policy-records
    // "Admission rules see the verified payload"). Without them `decide` refuses exactly when it
    // refuses with them, or admits where they might still refuse: rules only restrict.
    let deferred = deferred_rules(&policy, inputs.payload_predicates());
    let first_policy: Policy = if deferred {
        policy
            .iter()
            .filter(|r| !uses_any(r, inputs.payload_predicates()))
            .cloned()
            .collect()
    } else {
        policy.clone()
    };
    let hooks = inputs.grant_hooks();
    let mut state = model_state(store, inputs, &m)?;
    let presented = match hooks {
        Some(h) => h.present(&hook_message(store, &d, &sender, signed, &state, now))?,
        None => Vec::new(),
    };
    for e in &presented {
        if !state.grants.iter().any(|g| g.id == e.grant.id) {
            state.grants.push(e.grant.clone());
        }
    }
    state.facts.clone_from(&facts);
    let (witness, layers) =
        match admission(store, inputs, hooks, &d, &state, &m, &first_policy, now)? {
            Admission::Admit(w, layers) => (w, layers),
            Admission::ReceiptOnly => return receipt_only(store, signed, &sender, now),
        };
    let effect = match hooks {
        Some(h) => h.admit(
            &hook_message(store, &d, &sender, signed, &state, now),
            &witness,
        )?,
        None => Effect::None,
    };
    if let Effect::Existing(record) = effect {
        return Ok(IngestOutcome::Existing { record });
    }
    let presented = match hooks {
        Some(h) => presented_records(store, inputs, h, presented)?,
        None => Vec::new(),
    };
    let target = target(store, &d)?;
    let rules = inputs
        .type_rules(&d.message.protocol.hash, &d.message.path)
        .cloned()
        .unwrap_or_default();
    data_type(&d, &rules)?;
    let doc = json_ld(&d)?;
    let contexts = TypeContexts {
        inner: inputs.contexts(),
        allowed: &rules.contexts,
    };
    let quads = match &doc {
        Some(doc) => Some(project::expand(doc, &contexts, inputs.pins())?),
        None => None,
    };
    let env = ProofEnv {
        store,
        contexts: &contexts,
        pins: inputs.pins(),
        now,
    };
    let proofs = issuer_proofs(&env, &d, doc.as_ref(), &rules)?;
    let verified = Verified {
        message: &m,
        protocol_uri: &d.message.protocol.uri,
        data_format: d.message.data_format.as_deref(),
        document: doc.as_ref(),
        proofs: proofs.as_ref().map_or(&[], |p| p.checks.as_slice()),
        strength: proofs.as_ref().and_then(|p| p.strength),
        unverified: proofs.as_ref().is_some_and(|p| p.unverified),
        envelope,
    };
    facts.extend(
        inputs
            .payload_facts(store, &verified)
            .map_err(|e| predicate_refusal(&policy, &e))?,
    );
    let (witness, layers) = if deferred {
        let mut full = state.clone();
        full.facts.clone_from(&facts);
        match admission(store, inputs, hooks, &d, &full, &m, &policy, now)? {
            Admission::Admit(w, layers) => (w, layers),
            Admission::ReceiptOnly => return receipt_only(store, signed, &sender, now),
        }
    } else {
        (witness, layers)
    };
    inputs.check_record(store, &verified)?;
    shapes(inputs, &d, quads.as_deref())?;
    let projection = match (&doc, quads) {
        (Some(doc), Some(q)) => Some((q, project::valid_time(doc, now)?)),
        _ => None,
    };
    let outcome = commit(
        store,
        inputs,
        Admitted {
            decoded: &d,
            sender: &sender,
            now,
            author,
            witness,
            target,
            rules,
            proofs,
            projection,
            presented,
            effect,
            grants_protocol: hooks.map(|h| h.protocol().clone()),
            layers,
        },
    )?;
    if let IngestOutcome::Admitted { record, .. } = &outcome {
        inputs.post_admission(
            store,
            &AdmittedRecord {
                record: *record,
                message: &m,
                payload: &signed.payload,
                facts: &facts,
                now,
            },
        );
    }
    Ok(outcome)
}

/// Whether a rule's condition names one of `preds`.
fn uses_any(r: &Rule, preds: &[String]) -> bool {
    fn walk(c: &Cond, preds: &[String]) -> bool {
        match c {
            Cond::Fact { pred, .. } => preds.contains(pred),
            Cond::Not { c } => walk(c, preds),
            Cond::And { a, b } | Cond::Or { a, b } => walk(a, preds) || walk(b, preds),
            Cond::Always
            | Cond::SenderIn { .. }
            | Cond::ProtocolIs { .. }
            | Cond::ActionIs { .. } => false,
        }
    }
    walk(&r.deny, preds)
}

/// Whether some admission rule names a payload predicate.
fn deferred_rules(policy: &Policy, preds: &[String]) -> bool {
    !preds.is_empty()
        && policy
            .iter()
            .any(|r| r.stage == Stage::Admission && uses_any(r, preds))
}

/// The refusal of a predicate that could not be evaluated (fail closed): the first rule naming it,
/// at that rule's stage, with reason `predicate-error`.
// @tg: implements:: [[openspec:policy-records#Named predicates are computed by the core]] {note: "fail closed"}
fn predicate_refusal(policy: &Policy, e: &FactError) -> Refusal {
    let rule = policy
        .iter()
        .find(|r| uses_any(r, core::slice::from_ref(&e.predicate)));
    Refusal {
        stage: rule.map_or(Stage::Admission, |r| r.stage),
        rule: rule.map_or_else(|| PREDICATE_ERROR.to_string(), |r| r.id.clone()),
        error: Some(PREDICATE_ERROR.to_string()),
    }
}

/// What the grant hooks see of the message.
fn hook_message<'a>(
    store: &'a OwnerStore,
    d: &'a Decoded,
    sender: &'a str,
    signed: &'a SignedMessage,
    state: &'a State,
    now: NodeTime,
) -> HookMessage<'a> {
    HookMessage {
        store,
        message: &d.message,
        data: d.data.as_deref(),
        record: d.signed_cid,
        sender,
        presentation: signed.presentation.as_deref(),
        state,
        now,
    }
}

/// The presented grants to write: those marked for storage and not stored yet, each with the
/// projection of its credential under the `credenza:grants` `grant` type's contexts.
fn presented_records(
    store: &OwnerStore,
    inputs: &dyn CompiledInputs,
    hooks: &dyn GrantHooks,
    presented: Vec<GrantEntry>,
) -> Step<Vec<(GrantEntry, Vec<oxrdf::Quad>)>> {
    let mut out: Vec<(GrantEntry, Vec<oxrdf::Quad>)> = Vec::new();
    let path = [GRANT_PATH.to_string()];
    let rules = inputs
        .type_rules(&hooks.protocol().hash, &path)
        .cloned()
        .unwrap_or_default();
    for e in presented {
        if !e.store || grants::is_stored(store, &e.id)? || out.iter().any(|(x, _)| x.id == e.id) {
            continue;
        }
        let doc: Json = serde_json::from_slice(&e.credential)
            .map_err(|_| Refusal::with_error(RefusalRule::ProjectionFailed, "InvalidDocument"))?;
        let contexts = TypeContexts {
            inner: inputs.contexts(),
            allowed: &rules.contexts,
        };
        let quads = project::expand(&doc, &contexts, inputs.pins())?;
        out.push((e, quads));
    }
    Ok(out)
}

/// The path of grant records under `credenza:grants`.
const GRANT_PATH: &str = "grant";

/// Step 1, decode: the strict signed form, bounded before parsing.
fn decode(payload: &[u8]) -> Result<Decoded, Refusal> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Refusal::by(RefusalRule::DataTooLarge));
    }
    decode_message(payload).map_err(|_| Refusal::by(RefusalRule::MalformedMessage))
}

/// Whether the record of this signed message was already admitted (design D8): then ingest
/// returns `Existing` and writes nothing; a refused message has no record and is evaluated again.
// @tg: implements:: [[openspec:record-ingest#Re-ingest is idempotent]]
fn existing(store: &OwnerStore, record_iri: &str) -> Result<bool, IngestError> {
    Ok(store
        .item(record_iri)?
        .is_some_and(|i| i.kind == ItemKind::Record))
}

/// The record already admitted for the same `M` under another signature (m2-tsp-identity D8): a
/// message is identified by `messageHash = sha2-256(JCS(M))`, and composite signing is
/// randomized, so a fresh signature over a recorded `M` is a duplicate, found by the stored
/// `JCS(M)`. Asked only once the new signature verifies: a signature that does not is evaluated
/// (and refused) like any other.
// @tg: implements:: [[openspec:tsp-messaging#Replays are idempotent]]
fn same_message(store: &OwnerStore, d: &Decoded) -> Result<Option<Cid>, IngestError> {
    let Ok(jcs) = std::str::from_utf8(&d.message_jcs) else {
        return Ok(None);
    };
    let view = store.db().now();
    for s in read::subjects(&view, vocab::SIGNED_MESSAGE, &Value::str(jcs))? {
        let Value::Iri(rec) = view.decode(s)? else {
            continue;
        };
        let Some(cid) = rec
            .strip_prefix("urn:cz:record:")
            .and_then(|c| Cid::parse(c).ok())
        else {
            continue;
        };
        if existing(store, &rec)? {
            return Ok(Some(cid));
        }
    }
    Ok(None)
}

/// Step 2, bind data: the data hashes to `dataCid` and stays under the 64 MiB ceiling.
// @tg: implements:: [[openspec:record-ingest#Data is bound by CID]]
fn bind_data(d: &Decoded) -> Result<(), Refusal> {
    let Some(cid) = &d.message.data_cid else {
        return Ok(());
    };
    let Some(data) = &d.data else {
        return Err(Refusal::by(RefusalRule::DataCidMismatch));
    };
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_SIZE_CEILING {
        return Err(Refusal::by(RefusalRule::DataTooLarge));
    }
    if &Cid::of(data) != cid {
        return Err(Refusal::by(RefusalRule::DataCidMismatch));
    }
    Ok(())
}

/// The author-signature result: `authorSigOk` and the method that verified it.
struct AuthorCheck {
    ok: bool,
    method: Option<String>,
}

/// Step 3, author signature: the composite signature over `"credenza/message/v1\0" ‖ JCS(M)`
/// against the author's assertion methods valid at node time, from the stored DID documents
/// (design D9). An author with no stored document is refused (`author-unresolvable`); otherwise
/// the result is `authorSigOk`, which `decide` refuses on in its own order. This is the receipt
/// clock of m2-tsp-identity D3: the message's `dateCreated` is not an input, and the node time
/// used is stored as `signatureVerifiedAt`.
// @tg: implements:: [[openspec:record-ingest#Author signature is verified once]]
// @tg: implements:: [[openspec:identity-resolution#Messages verify against the key valid at receipt]] {note: "stored with signatureVerifiedAt"}
fn author_signature(store: &OwnerStore, d: &Decoded, now: NodeTime) -> Step<AuthorCheck> {
    let fail = AuthorCheck {
        ok: false,
        method: None,
    };
    let doc = match did::document_at(store, &d.message.author, now)? {
        Stored::Unknown => return Err(RefusalRule::AuthorUnresolvable.into()),
        Stored::NotValid => return Ok(fail),
        Stored::Document(doc) => doc,
    };
    let Ok(sig) = decode_composite_signature(&d.author_sig) else {
        return Ok(fail);
    };
    let mut m = Vec::with_capacity(SIGNING_PREFIX.len() + d.message_jcs.len());
    m.extend_from_slice(SIGNING_PREFIX);
    m.extend_from_slice(&d.message_jcs);
    for vm in did::assertion_methods(&doc) {
        if let PublicKey::Composite(k) = &vm.key
            && check_rfc10073(&mut Primitives, k, &m, CTX, &sig).is_ok_and(accept_composite)
        {
            return Ok(AuthorCheck {
                ok: true,
                method: Some(vm.id),
            });
        }
    }
    Ok(fail)
}

/// The model message of a decoded one: the envelope's sender and custody, node time, and
/// `authorSigOk` from step 3.
fn model_message(
    d: &Decoded,
    signed: &SignedMessage,
    sender: &str,
    now: NodeTime,
    author_sig_ok: bool,
) -> ModelMessage {
    let m = &d.message;
    ModelMessage {
        author: m.author.clone(),
        sender: sender.to_string(),
        sealed_to: signed.sealed_to,
        protocol: m.protocol.hash.clone(),
        path: m.path.clone(),
        action: m.op,
        recipient: m.recipient.clone(),
        parent: m.parent.clone(),
        grant: m.grant.clone(),
        at: u64::try_from(now.0).unwrap_or(0),
        author_sig_ok,
    }
}

enum Admission {
    Admit(Witness, Vec<Layer>),
    ReceiptOnly,
}

/// Whether the inputs' write check sees this decision: an admission, or a refusal at stage
/// `admission` after the author checks passed (see [`crate::WriteCheck`]).
fn write_checked(d: &Decision) -> bool {
    match d {
        Decision::Admit { .. } => true,
        Decision::Refuse { stage, rule } => {
            *stage == Stage::Admission
                && [
                    cz_authz::decide::UNKNOWN_PROTOCOL,
                    cz_authz::decide::UNKNOWN_PATH,
                    cz_authz::decide::NO_AUTHORITY,
                ]
                .contains(&rule.as_str())
        }
    }
}

/// The relay's routing of `m` (relay-host "Custody routing implements route"): the proven
/// `route .relay` of the authorization model, then, for a `projected` outcome, the grant hooks'
/// node-delegation bound, which may only turn it into `receiptOnly`. Ingest on a relay decides
/// through this function and nothing else; with no hooks it is exactly `route .relay`.
// @tg: implements:: [[openspec:relay-host#Custody routing implements route]]
pub fn relay_outcome(
    state: &State,
    policy: &Policy,
    m: &ModelMessage,
    hooks: Option<&dyn GrantHooks>,
) -> Outcome {
    match cz_authz::route(Host::Relay, state, policy, m) {
        Outcome::Projected { .. } if hooks.is_some_and(|h| !h.relay_may_project(state, m)) => {
            Outcome::ReceiptOnly
        }
        o => o,
    }
}

/// Step 4, `decide` (or `route` on a relay), the proven M0 model, on the compiled inputs, the
/// presented grants and the store's records; then the inputs' write check, which may only refuse.
/// On a relay, the grant hooks may keep only a receipt when no node delegation covers the message.
// @tg: implements:: [[openspec:record-ingest#Admission is recorded with the record]] {note: "witness from decide"}
#[allow(clippy::too_many_arguments)]
fn admission(
    store: &OwnerStore,
    inputs: &dyn CompiledInputs,
    hooks: Option<&dyn GrantHooks>,
    d: &Decoded,
    state: &State,
    m: &ModelMessage,
    policy: &Policy,
    now: NodeTime,
) -> Step<Admission> {
    let decision = match inputs.host() {
        Host::Core => cz_authz::decide(state, policy, m),
        // Only refuses, and before `route`: a system-protocol record by anyone but the owner.
        Host::Relay if inputs.owner_only(&m.protocol) && m.author != store.vid() => {
            return Err(Halt::Refuse(Refusal::by(RefusalRule::SystemProtocol)));
        }
        Host::Relay => match relay_outcome(state, policy, m, hooks) {
            Outcome::Projected { w } => Decision::Admit { w },
            Outcome::ReceiptOnly => return Ok(Admission::ReceiptOnly),
            Outcome::Refused { stage, rule } => Decision::Refuse { stage, rule },
        },
    };
    let layers = match inputs.write_check() {
        Some(check) if write_checked(&decision) => check.check(
            store,
            &DecidedWrite {
                decoded: d,
                message: m,
                decision: &decision,
                now,
            },
        )?,
        _ => Vec::new(),
    };
    match decision {
        Decision::Admit { w } => Ok(Admission::Admit(w, layers)),
        Decision::Refuse { stage, rule } => Err(Halt::Refuse(Refusal {
            stage,
            rule,
            error: None,
        })),
    }
}

/// The record an `update` supersedes or a `delete` retracts.
struct Target {
    iri: String,
    op: Action,
}

/// The target of an `update` or `delete`: `parent` names a current record of the same protocol
/// and path (not already superseded or retracted).
fn target(store: &OwnerStore, d: &Decoded) -> Step<Option<Target>> {
    let m = &d.message;
    if !matches!(m.op, Action::Update | Action::Delete) {
        return Ok(None);
    }
    let Some(parent) = &m.parent else {
        return Err(RefusalRule::UnknownTarget.into());
    };
    let t_iri = format!("urn:cz:record:{parent}");
    let view = store.db().now();
    let Some(r) = model_record(&view, &t_iri)? else {
        return Err(RefusalRule::UnknownTarget.into());
    };
    if r.protocol != m.protocol.hash || r.path != m.path {
        return Err(RefusalRule::UnknownTarget.into());
    }
    let replaced = !read::subjects(&view, vocab::SUPERSEDES, &iri(&t_iri))?.is_empty()
        || !read::subjects(&view, vocab::RETRACTS, &iri(&t_iri))?.is_empty();
    if replaced {
        return Err(RefusalRule::UnknownTarget.into());
    }
    Ok(Some(Target {
        iri: t_iri,
        op: m.op,
    }))
}

/// The type checks before any proof or projection: `dataFormat` is declared and the data fits the
/// type's `maxSize`.
// @tg: implements:: [[openspec:record-ingest#Data matches its declared type]]
fn data_type(d: &Decoded, rules: &TypeRules) -> Result<(), Refusal> {
    let Some(format) = &d.message.data_format else {
        return Ok(());
    };
    if !rules.data_formats.iter().any(|f| f == format) {
        return Err(Refusal::by(RefusalRule::DataFormatMismatch));
    }
    let size = d.data.as_ref().map_or(0, Vec::len);
    if u64::try_from(size).unwrap_or(u64::MAX) > rules.max_size {
        return Err(Refusal::by(RefusalRule::DataTooLarge));
    }
    Ok(())
}

/// The JSON-LD data of a projected media type, parsed.
fn json_ld(d: &Decoded) -> Result<Option<Json>, Refusal> {
    let Some(format) = &d.message.data_format else {
        return Ok(None);
    };
    if !JSONLD_TYPES.contains(&format.as_str()) {
        return Ok(None);
    }
    let data = d.data.as_deref().unwrap_or_default();
    match serde_json::from_slice::<Json>(data) {
        Ok(v @ Json::Object(_)) => Ok(Some(v)),
        _ => Err(Refusal::with_error(
            RefusalRule::ProjectionFailed,
            "InvalidDocument",
        )),
    }
}

/// The checked proofs of a credential, its strength, and whether it is admitted unverified.
struct ProofSet {
    checks: Vec<ProofCheck>,
    /// The clock each check's key was resolved on, by position.
    clocks: Vec<proofs::ProofClock>,
    strength: Option<Strength>,
    unverified: bool,
}

/// Step 5, issuer proofs: every Data Integrity proof verified once, then `acceptInbound` under the
/// type's required strength (record-ingest "Only verified credentials are projected").
// @tg: implements:: [[openspec:record-ingest#Issuer proofs are verified once at ingest]]
// @tg: implements:: [[openspec:record-ingest#Only verified credentials are projected]]
fn issuer_proofs(
    env: &ProofEnv<'_>,
    d: &Decoded,
    doc: Option<&Json>,
    rules: &TypeRules,
) -> Step<Option<ProofSet>> {
    let (Some(doc), Some(format)) = (doc, &d.message.data_format) else {
        return Ok(None);
    };
    if !CREDENTIAL_TYPES.contains(&format.as_str()) {
        return Ok(None);
    }
    let (checks, clocks): (Vec<ProofCheck>, Vec<proofs::ProofClock>) =
        proofs::verify_proofs(env, doc)?.into_iter().unzip();
    let model: Vec<cz_model::Proof> = checks.iter().map(ProofCheck::model).collect();
    match accept_inbound(rules.required_strength, &model) {
        Ok(s) => Ok(Some(ProofSet {
            checks,
            clocks,
            strength: Some(s),
            unverified: false,
        })),
        Err(Failure::SignatureInvalid) => Err(RefusalRule::CredentialProofFailed.into()),
        Err(Failure::NoVerifiedProof) if rules.allow_unverified => Ok(Some(ProofSet {
            checks,
            clocks,
            strength: None,
            unverified: true,
        })),
        Err(Failure::NoVerifiedProof) => Err(RefusalRule::CredentialUnverified.into()),
        Err(Failure::ProofTooWeak) => Err(RefusalRule::ProofTooWeak.into()),
    }
}

/// Step 6, shapes: the type's shapes (closed SHACL subset) over the projected quads, when the
/// inputs declare any (m1-protocols-grants-policy).
fn shapes(
    inputs: &dyn CompiledInputs,
    d: &Decoded,
    quads: Option<&[oxrdf::Quad]>,
) -> Result<(), Refusal> {
    let Some(quads) = quads else {
        return Ok(());
    };
    match inputs.shapes(&d.message.protocol.hash, &d.message.path) {
        Some(check) => check.check(quads),
        None => Ok(()),
    }
}

/// The receipt already kept for the same sender, payload CID and outcome, if any: a relay keeps
/// one receipt per opaque message whenever it is retransmitted (mailbox "Duplicate arrivals are
/// idempotent", m2-mailbox task 5.3).
fn kept_receipt(
    store: &OwnerStore,
    sender: &str,
    payload: &Cid,
    outcome: &str,
) -> Result<Option<String>, IngestError> {
    let view = store.db().now();
    for s in read::subjects(
        &view,
        cz_store::vocab::PAYLOAD_CID,
        &Value::str(payload.to_string()),
    )? {
        if read::string(read::one(&view, s, cz_store::vocab::SENDER)?).as_deref() == Some(sender)
            && read::string(read::one(&view, s, vocab::OUTCOME)?).as_deref() == Some(outcome)
            && let Value::Iri(r) = view.decode(s)?
        {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// On a relay, an owner-custody message is kept as a receipt only.
fn receipt_only(
    store: &OwnerStore,
    signed: &SignedMessage,
    sender: &str,
    now: NodeTime,
) -> Step<IngestOutcome> {
    let payload = Cid::of(&signed.payload);
    if let Some(receipt) = kept_receipt(store, sender, &payload, "receiptOnly")? {
        return Ok(IngestOutcome::ReceiptOnly { receipt });
    }
    let mut id = b"credenza/receipt-only/v1\0".to_vec();
    id.extend_from_slice(sender.as_bytes());
    id.push(0);
    id.extend_from_slice(&payload.to_bytes());
    id.extend_from_slice(&now.0.to_be_bytes());
    let receipt = cz_store::vocab::receipt_iri(&Cid::of(&id));
    let s = iri(&receipt);
    let size = i64::try_from(signed.payload.len()).unwrap_or(i64::MAX);
    let written = store.commit(
        &[ItemWrite {
            kind: ItemKind::Receipt,
            iri: receipt.clone(),
            data: None,
            retention: Retention::Forever,
            received_at: now,
        }],
        |tx| {
            let a = Valid::ALWAYS;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::SENDER),
                Value::str(sender),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::PAYLOAD_CID),
                Value::str(payload.to_string()),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::PAYLOAD_SIZE),
                Value::Int(size),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(vocab::OUTCOME),
                Value::str("receiptOnly"),
                a,
            )?;
            Ok(())
        },
    );
    match written {
        Ok(_) | Err(cz_store::StoreError::ItemExists { .. }) => {
            Ok(IngestOutcome::ReceiptOnly { receipt })
        }
        Err(e) => Err(e.into()),
    }
}

/// What a relay keeps of a nested owner-custody message it cannot open (m2-tsp-identity task 3.10,
/// tsp-messaging "Owner-custody messages travel nested through the relay"): envelope fields only.
#[derive(Debug, Clone, Copy)]
pub struct HeldEnvelope<'a> {
    /// The sender VID of the outer envelope.
    pub sender: &'a str,
    /// The receiver VID of the inner message (the owner).
    pub inner_receiver: &'a str,
    /// The size in bytes of the envelope as received.
    pub size: u64,
    /// The opaque inner TSP message, kept as the receipt's blob for the owner's mailbox.
    pub inner: &'a [u8],
}

/// Writes the receipt of a held owner-custody message: sender VID, inner receiver VID, envelope
/// size, CID of the opaque inner bytes and node time, with the inner bytes as its blob, and
/// nothing from the inner payload. A receipt, not a record: ingest stays the only record write
/// path. Idempotent per sender and inner bytes: a retransmission returns the receipt already kept
/// (mailbox "Duplicate arrivals are idempotent"). Returns the receipt IRI.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]] {note: "envelope-only receipt"}
pub fn hold_opaque(
    store: &OwnerStore,
    held: &HeldEnvelope<'_>,
    now: NodeTime,
) -> Result<String, IngestError> {
    let inner = Cid::of(held.inner);
    if let Some(receipt) = kept_receipt(store, held.sender, &inner, vocab::HELD)? {
        return Ok(receipt);
    }
    let mut id = b"credenza/held/v1\0".to_vec();
    id.extend_from_slice(held.sender.as_bytes());
    id.push(0);
    id.extend_from_slice(&inner.to_bytes());
    id.extend_from_slice(&now.0.to_be_bytes());
    let receipt = cz_store::vocab::receipt_iri(&Cid::of(&id));
    let s = iri(&receipt);
    let size = i64::try_from(held.size).unwrap_or(i64::MAX);
    let written = store.commit(
        &[ItemWrite {
            kind: ItemKind::Receipt,
            iri: receipt.clone(),
            data: Some(held.inner),
            retention: Retention::Forever,
            received_at: now,
        }],
        |tx| {
            let a = Valid::ALWAYS;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::SENDER),
                Value::str(held.sender),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(vocab::INNER_RECEIVER),
                Value::str(held.inner_receiver),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::PAYLOAD_CID),
                Value::str(inner.to_string()),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(cz_store::vocab::PAYLOAD_SIZE),
                Value::Int(size),
                a,
            )?;
            tx.assert_in(
                PartGraph::Receipt,
                &s,
                iri(vocab::OUTCOME),
                Value::str(vocab::HELD),
                a,
            )?;
            Ok(())
        },
    );
    match written {
        Ok(_) | Err(cz_store::StoreError::ItemExists { .. }) => Ok(receipt),
        Err(e) => Err(e.into()),
    }
}

/// Crash injection inside the ingest transaction (feature `failpoints`): an armed point aborts the
/// transaction there, as if the process died.
#[derive(Default)]
struct Crash {
    #[cfg_attr(not(feature = "failpoints"), allow(dead_code))]
    point: Option<&'static str>,
}

impl Crash {
    #[cfg(feature = "failpoints")]
    fn at(&mut self, point: &'static str) -> tiramemsu::Result<()> {
        if cz_store::failpoints::armed() == Some(point) {
            cz_store::failpoints::disarm();
            self.point = Some(point);
            return Err(tiramemsu::Error::custom("injected crash"));
        }
        Ok(())
    }

    #[cfg(not(feature = "failpoints"))]
    #[inline(always)]
    fn at(&mut self, _point: &'static str) -> tiramemsu::Result<()> {
        Ok(())
    }
}

fn jcs_string(v: &Json) -> String {
    cz_crypto::jcs::canonicalize_value(v)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

fn model_name<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Json::String(s)) => s,
        _ => String::new(),
    }
}

/// The immutable record-node statements (record-ingest "Record nodes are immutable"); `kind`,
/// `receivedAt`, `retention` and `dataCid` are written by the store.
// @tg: implements:: [[openspec:record-ingest#Record nodes are immutable]]
fn stage_record(tx: &mut Tx<'_>, rec: &Value, a: &Admitted<'_>) -> tiramemsu::Result<()> {
    let item = cz_store::item_iri(rec);
    let part = PartGraph::ItemOf(&item);
    let m = &a.decoded.message;
    let all = Valid::ALWAYS;
    let path = serde_json::to_string(&m.path).unwrap_or_default();
    tx.assert_in(
        part,
        rec,
        iri(vocab::OP),
        Value::str(model_name(&m.op)),
        all,
    )?;
    tx.assert_in(
        part,
        rec,
        iri(vocab::PROTOCOL_URI),
        Value::str(&*m.protocol.uri),
        all,
    )?;
    tx.assert_in(
        part,
        rec,
        iri(vocab::PROTOCOL_HASH),
        Value::str(&*m.protocol.hash),
        all,
    )?;
    tx.assert_in(part, rec, iri(vocab::PATH), Value::str(path), all)?;
    tx.assert_in(part, rec, iri(vocab::AUTHOR), Value::str(&*m.author), all)?;
    tx.assert_in(
        part,
        rec,
        iri(cz_store::vocab::SENDER),
        Value::str(a.sender),
        all,
    )?;
    for (p, v) in [
        (vocab::RECIPIENT, &m.recipient),
        (vocab::PARENT, &m.parent),
        (vocab::GRANT, &m.grant),
        (vocab::MEDIA_TYPE, &m.data_format),
    ] {
        if let Some(v) = v {
            tx.assert_in(part, rec, iri(p), Value::str(&**v), all)?;
        }
    }
    if let Some(data) = &a.decoded.data {
        let n = i64::try_from(data.len()).unwrap_or(i64::MAX);
        tx.assert_in(part, rec, iri(vocab::DATA_SIZE), Value::Int(n), all)?;
    }
    tx.assert_in(
        part,
        rec,
        iri(vocab::DATE_CREATED),
        Value::str(&*m.date_created),
        all,
    )?;
    let signed = String::from_utf8(a.decoded.message_jcs.clone())
        .map_err(|_| tiramemsu::Error::custom("message is not UTF-8"))?;
    tx.assert_in(
        part,
        rec,
        iri(vocab::SIGNED_MESSAGE),
        Value::str(signed),
        all,
    )?;
    tx.assert_in(
        part,
        rec,
        iri(vocab::AUTHOR_SIG),
        Value::str(&*a.decoded.author_sig),
        all,
    )?;
    Ok(())
}

/// The layers admitted with the record: author signature, `admittedUnder` (with the protocol
/// hash), proof results and strength, the `unverified` flag.
fn stage_layers(tx: &mut Tx<'_>, rec: &Value, a: &Admitted<'_>) -> tiramemsu::Result<()> {
    let item = cz_store::item_iri(rec);
    let part = PartGraph::ItemOf(&item);
    let all = Valid::ALWAYS;
    if a.author.ok {
        tx.assert_in(
            part,
            rec,
            iri(vocab::AUTHOR_SIGNATURE),
            Value::str("verified"),
            all,
        )?;
        tx.assert_in(
            part,
            rec,
            iri(vocab::SIGNATURE_VERIFIED_AT),
            Value::Int(a.now.0),
            all,
        )?;
    }
    if let Some(vm) = &a.author.method {
        tx.assert_in(
            part,
            rec,
            iri(vocab::VERIFICATION_METHOD),
            Value::str(&**vm),
            all,
        )?;
    }
    let witness = serde_json::to_value(&a.witness).unwrap_or(Json::Null);
    tx.assert_in(
        part,
        rec,
        iri(vocab::ADMITTED_UNDER),
        Value::str(jcs_string(&witness)),
        all,
    )?;
    tx.assert_in(
        part,
        rec,
        iri(vocab::ADMITTED_PROTOCOL),
        Value::str(&*a.decoded.message.protocol.hash),
        all,
    )?;
    if let Witness::GrantChain { ids } = &a.witness {
        for g in ids {
            tx.assert_in(part, rec, iri(vocab::ADMITTED_GRANT), Value::str(&**g), all)?;
        }
    }
    for l in &a.layers {
        tx.assert_in(part, rec, iri(&l.predicate), Value::str(&*l.value), all)?;
    }
    if let Some(p) = &a.proofs {
        for (i, c) in p.checks.iter().enumerate() {
            let mut v = serde_json::json!({
                "index": c.index,
                "suite": c.suite,
                "cls": c.cls,
                "check": c.check,
                "method": c.method,
                "issuerBound": c.issuer_bound,
            });
            // The creation clock's layers (m2-tsp-identity D3): `issuerKeyValidAt`, and
            // `issuerKeyRotated` for the `issuer-key-rotated` predicate.
            if let Some(clock) = p.clocks.get(i)
                && let Some(valid_at) = clock.valid_at
                && let Json::Object(m) = &mut v
            {
                m.insert(
                    cz_identity::ISSUER_KEY_VALID_AT.into(),
                    Json::from(valid_at),
                );
                m.insert("issuerKeyRotated".into(), Json::Bool(clock.rotated));
            }
            tx.assert_in(
                part,
                rec,
                iri(vocab::PROOF_RESULT),
                Value::str(jcs_string(&v)),
                all,
            )?;
        }
        if let Some(s) = p.strength {
            tx.assert_in(
                part,
                rec,
                iri(vocab::PROOF_STRENGTH),
                Value::str(model_name(&s)),
                all,
            )?;
        }
        if p.unverified {
            tx.assert_in(
                part,
                rec,
                iri(vocab::VERIFICATION),
                Value::str("unverified"),
                all,
            )?;
        }
    }
    Ok(())
}

/// Flags records admitted under a grant revoked at or before `now` with `grantRevokedAt`, once
/// (record-ingest "Admission is recorded with the record"): they stay current.
fn stage_revocations(
    tx: &mut Tx<'_>,
    inputs: &dyn CompiledInputs,
    now: NodeTime,
) -> tiramemsu::Result<u64> {
    let Some(p_grant) = tx.lookup(&iri(vocab::ADMITTED_GRANT))? else {
        return Ok(0);
    };
    let mut n = 0;
    for (gid, at) in inputs.revoked() {
        let at = i64::try_from(*at).unwrap_or(i64::MAX);
        if at > now.0 {
            continue;
        }
        let Some(o) = tx.lookup(&Value::str(&**gid))? else {
            continue;
        };
        let p_rev = tx.encode(iri(vocab::GRANT_REVOKED_AT))?;
        for row in tx.live_rows(None, Some(p_grant), Some(o))? {
            let s = ObjectId::from_raw(row.s);
            if tx.live_rows(Some(s), Some(p_rev), None)?.is_empty() {
                let subject = cz_store::item_iri(&tx.decode(s)?);
                tx.assert_in(
                    PartGraph::ItemOf(&subject),
                    s,
                    p_rev,
                    Value::Int(at),
                    Valid::ALWAYS,
                )?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Flags the records admitted under grants that `inputs` lists as revoked at or before `now` with
/// `grantRevokedAt` (the revocation's node time), in one transaction; they are never retracted.
/// Returns how many records were flagged (no transaction when none).
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:record-ingest#Admission is recorded with the record]] {note: "grantRevokedAt"}
pub fn record_revocations(
    store: &OwnerStore,
    inputs: &dyn CompiledInputs,
    now: NodeTime,
) -> Result<u64, IngestError> {
    let due = {
        let view = store.db().now();
        let mut due = false;
        for (gid, at) in inputs.revoked() {
            if i64::try_from(*at).unwrap_or(i64::MAX) > now.0 {
                continue;
            }
            for s in read::subjects(&view, vocab::ADMITTED_GRANT, &Value::str(&**gid))? {
                if read::one(&view, s, vocab::GRANT_REVOKED_AT)?.is_none() {
                    due = true;
                }
            }
        }
        due
    };
    if !due {
        return Ok(0);
    }
    let mut n = 0;
    store.commit(&[], |tx| {
        n = stage_revocations(tx, inputs, now)?;
        Ok(())
    })?;
    Ok(n)
}

/// The grant statements of an admitted message: each presented grant as a `credenza:grants`
/// record (credential as data, its projection) with its grant node; the grant the message itself
/// carries; or the revocation of a subtree, flagging what was admitted under it.
fn stage_grants(tx: &mut Tx<'_>, rec_iri: &str, a: &Admitted<'_>) -> tiramemsu::Result<()> {
    let all = Valid::ALWAYS;
    for (e, quads) in &a.presented {
        let g_iri = cz_store::vocab::record_iri(&Cid::of(&e.credential));
        let g = iri(&g_iri);
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::OP),
            Value::str("create"),
            all,
        )?;
        if let Some(p) = &a.grants_protocol {
            tx.assert_in(
                PartGraph::ItemOf(&g_iri),
                &g,
                iri(vocab::PROTOCOL_URI),
                Value::str(&*p.uri),
                all,
            )?;
            tx.assert_in(
                PartGraph::ItemOf(&g_iri),
                &g,
                iri(vocab::PROTOCOL_HASH),
                Value::str(&*p.hash),
                all,
            )?;
        }
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::PATH),
            Value::str(r#"["grant"]"#),
            all,
        )?;
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::AUTHOR),
            Value::str(&*e.grant.issuer),
            all,
        )?;
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(cz_store::vocab::SENDER),
            Value::str(a.sender),
            all,
        )?;
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::MEDIA_TYPE),
            Value::str("application/ld+json"),
            all,
        )?;
        let n = i64::try_from(e.credential.len()).unwrap_or(i64::MAX);
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::DATA_SIZE),
            Value::Int(n),
            all,
        )?;
        tx.assert_in(
            PartGraph::ItemOf(&g_iri),
            &g,
            iri(vocab::PRESENTED_IN),
            iri(rec_iri),
            all,
        )?;
        project::stage(tx, &g_iri, quads, Valid::from(a.now.0))?;
        grants::stage_grant(tx, e, &g_iri)?;
    }
    match &a.effect {
        Effect::Grant(e) => grants::stage_grant(tx, e, rec_iri)?,
        Effect::Revoke { ids, by } => {
            grants::stage_revoke(tx, ids, by, a.now)?;
        }
        Effect::None | Effect::Existing(_) => {}
    }
    Ok(())
}

/// Writes `timedOut` with the deadline's node time on each request record of `due` (record IRI,
/// deadline) that is a stored record and carries none yet, one transaction per request in
/// deadline order (then by IRI), so that each timeout has its own transaction number, which is its
/// mailbox sequence (m2-mailbox design D1, D6); nothing is retracted (protocol-definitions "Request
/// and response pairs"). Returns how many were written.
///
/// # Errors
///
/// A store failure; the timeouts committed before it stay.
pub fn record_timeouts(store: &OwnerStore, due: &[(String, i64)]) -> Result<u64, IngestError> {
    let mut todo: Vec<(String, i64)> = {
        let view = store.db().now();
        let mut todo = Vec::new();
        for (rec, deadline) in due {
            let Some(s) = read::id(&view, &iri(rec))? else {
                continue;
            };
            if read::one(&view, s, vocab::OP)?.is_some()
                && read::one(&view, s, vocab::TIMED_OUT)?.is_none()
                && !todo.iter().any(|(r, _)| r == rec)
            {
                todo.push((rec.clone(), *deadline));
            }
        }
        todo
    };
    todo.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    for (rec, deadline) in &todo {
        store.commit(&[], |tx| {
            tx.assert_in(
                PartGraph::ItemOf(rec),
                iri(rec),
                iri(vocab::TIMED_OUT),
                Value::Int(*deadline),
                Valid::ALWAYS,
            )?;
            Ok(())
        })?;
    }
    Ok(u64::try_from(todo.len()).unwrap_or(u64::MAX))
}

/// Steps 7 and 8, blob and commit: the blob first, then one transaction with the record node, its
/// layers, the cascade of an `update` or `delete` (the target's graph only, never child records),
/// the projection and the revocation flags.
// @tg: implements:: [[openspec:record-ingest#Supersede and retract cascade to the graph]]
// @tg: implements:: [[openspec:record-ingest#Projection into the record's named graph]]
// @tg: implements:: [[openspec:record-ingest#Valid time comes from content]]
fn commit(store: &OwnerStore, inputs: &dyn CompiledInputs, a: Admitted<'_>) -> Step<IngestOutcome> {
    let cid = a.decoded.signed_cid;
    let rec_iri = cz_store::vocab::record_iri(&cid);
    let rec = iri(&rec_iri);
    let mut items = vec![ItemWrite {
        kind: ItemKind::Record,
        iri: rec_iri.clone(),
        data: a.decoded.data.as_deref(),
        retention: a.rules.retention,
        received_at: a.now,
    }];
    for (e, _) in &a.presented {
        items.push(ItemWrite {
            kind: ItemKind::Record,
            iri: cz_store::vocab::record_iri(&Cid::of(&e.credential)),
            data: Some(&e.credential),
            retention: Retention::Forever,
            received_at: a.now,
        });
    }
    // A revocation releases the entry leases held under the grants it revokes (the whole subtree),
    // in its own transaction (m2-mailbox design D7, task 5.7).
    let stale_leases = match &a.effect {
        Effect::Revoke { ids, .. } => crate::mailbox::leases_under(store, ids, a.now)?,
        _ => Vec::new(),
    };
    let mut crash = Crash::default();
    let result = store.commit(&items, |tx| {
        stage_record(tx, &rec, &a)?;
        crash.at("ingest:after-record-node")?;
        stage_layers(tx, &rec, &a)?;
        crash.at("ingest:after-layers")?;
        if let Some(t) = &a.target {
            project::retract_graph(tx, &t.iri)?;
            let link = if t.op == Action::Update {
                vocab::SUPERSEDES
            } else {
                vocab::RETRACTS
            };
            tx.assert_in(
                PartGraph::ItemOf(&rec_iri),
                &rec,
                iri(link),
                iri(&t.iri),
                Valid::ALWAYS,
            )?;
        }
        crash.at("ingest:after-cascade")?;
        if let Some((quads, valid)) = &a.projection {
            project::stage(tx, &rec_iri, quads, *valid)?;
        }
        crash.at("ingest:after-projection")?;
        stage_grants(tx, &rec_iri, &a)?;
        crate::mailbox::stage_release(tx, &stale_leases)?;
        stage_revocations(tx, inputs, a.now)?;
        Ok(())
    });
    #[cfg(feature = "failpoints")]
    if let Some(point) = crash.point {
        return Err(Halt::Error(IngestError::InjectedCrash { point }));
    }
    result?;
    Ok(IngestOutcome::Admitted {
        record: cid,
        witness: a.witness,
    })
}
