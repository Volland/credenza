//! `ingest`: one private function per pipeline step, in the fixed order of design D7.

use cz_crypto::accept::{Failure, accept_composite, accept_inbound};
use cz_crypto::composite::{CTX, Primitives, check_rfc10073, decode_composite_signature};
use cz_identity::PublicKey;
use cz_model::{
    Action, Decision, Host, Message as ModelMessage, Outcome, Policy, Stage, Strength, Witness,
};
use cz_store::tiramemsu::{self, ObjectId, Tx, Valid, Value};
use cz_store::{
    Cid, ItemKind, ItemWrite, NodeTime, OwnerStore, Refusal as StoreRefusal, Retention,
};
use serde_json::Value as Json;

use crate::decode::{Decoded, MAX_PAYLOAD_BYTES, SIGNING_PREFIX, decode_message};
use crate::did::{self, Stored};
use crate::inputs::{CompiledInputs, DecidedWrite, Layer, MAX_SIZE_CEILING, TypeRules};
use crate::project::{self, CREDENTIAL_TYPES, JSONLD_TYPES, TypeContexts};
use crate::proofs::{self, ProofCheck, ProofEnv};
use crate::read::{self, iri};
use crate::rules::{Refusal, RefusalRule, stage_name};
use crate::state::{model_record, model_state};
use crate::{IngestError, IngestOutcome, LOCAL_SENDER, SignedMessage, vocab};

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
    let record_iri = cz_store::vocab::record_iri(&d.signed_cid);
    if existing(store, &record_iri)? {
        return Ok(IngestOutcome::Existing {
            record: d.signed_cid,
        });
    }
    bind_data(&d)?;
    let author = author_signature(store, &d, now)?;
    let m = model_message(&d, signed, &sender, now, author.ok);
    let (witness, layers) = match admission(store, inputs, &d, &m, now)? {
        Admission::Admit(w, layers) => (w, layers),
        Admission::ReceiptOnly => return receipt_only(store, signed, &sender, now),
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
    shapes(inputs, &d, quads.as_deref())?;
    let projection = match (&doc, quads) {
        (Some(doc), Some(q)) => Some((q, project::valid_time(doc, now)?)),
        _ => None,
    };
    commit(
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
            layers,
        },
    )
}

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
/// the result is `authorSigOk`, which `decide` refuses on in its own order.
// @tg: implements:: [[openspec:record-ingest#Author signature is verified once]]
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

/// Step 4, `decide` (or `route` on a relay), the proven M0 model, on the compiled inputs and the
/// store's records; then the inputs' write check, which may only refuse.
// @tg: implements:: [[openspec:record-ingest#Admission is recorded with the record]] {note: "witness from decide"}
fn admission(
    store: &OwnerStore,
    inputs: &dyn CompiledInputs,
    d: &Decoded,
    m: &ModelMessage,
    now: NodeTime,
) -> Step<Admission> {
    let state = model_state(store, inputs, m)?;
    let policy: Policy = inputs.policy().to_vec();
    let decision = match inputs.host() {
        Host::Core => cz_authz::decide(&state, &policy, m),
        Host::Relay => match cz_authz::route(Host::Relay, &state, &policy, m) {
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
    let checks = proofs::verify_proofs(env, doc)?;
    let model: Vec<cz_model::Proof> = checks.iter().map(ProofCheck::model).collect();
    match accept_inbound(rules.required_strength, &model) {
        Ok(s) => Ok(Some(ProofSet {
            checks,
            strength: Some(s),
            unverified: false,
        })),
        Err(Failure::SignatureInvalid) => Err(RefusalRule::CredentialProofFailed.into()),
        Err(Failure::NoVerifiedProof) if rules.allow_unverified => Ok(Some(ProofSet {
            checks,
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

/// On a relay, an owner-custody message is kept as a receipt only.
fn receipt_only(
    store: &OwnerStore,
    signed: &SignedMessage,
    sender: &str,
    now: NodeTime,
) -> Step<IngestOutcome> {
    let payload = Cid::of(&signed.payload);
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
            tx.assert(&s, iri(cz_store::vocab::SENDER), Value::str(sender), a)?;
            tx.assert(
                &s,
                iri(cz_store::vocab::PAYLOAD_CID),
                Value::str(payload.to_string()),
                a,
            )?;
            tx.assert(&s, iri(cz_store::vocab::PAYLOAD_SIZE), Value::Int(size), a)?;
            tx.assert(&s, iri(vocab::OUTCOME), Value::str("receiptOnly"), a)?;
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
    let m = &a.decoded.message;
    let all = Valid::ALWAYS;
    let path = serde_json::to_string(&m.path).unwrap_or_default();
    tx.assert(rec, iri(vocab::OP), Value::str(model_name(&m.op)), all)?;
    tx.assert(
        rec,
        iri(vocab::PROTOCOL_URI),
        Value::str(&*m.protocol.uri),
        all,
    )?;
    tx.assert(
        rec,
        iri(vocab::PROTOCOL_HASH),
        Value::str(&*m.protocol.hash),
        all,
    )?;
    tx.assert(rec, iri(vocab::PATH), Value::str(path), all)?;
    tx.assert(rec, iri(vocab::AUTHOR), Value::str(&*m.author), all)?;
    tx.assert(rec, iri(cz_store::vocab::SENDER), Value::str(a.sender), all)?;
    for (p, v) in [
        (vocab::RECIPIENT, &m.recipient),
        (vocab::PARENT, &m.parent),
        (vocab::GRANT, &m.grant),
        (vocab::MEDIA_TYPE, &m.data_format),
    ] {
        if let Some(v) = v {
            tx.assert(rec, iri(p), Value::str(&**v), all)?;
        }
    }
    if let Some(data) = &a.decoded.data {
        let n = i64::try_from(data.len()).unwrap_or(i64::MAX);
        tx.assert(rec, iri(vocab::DATA_SIZE), Value::Int(n), all)?;
    }
    tx.assert(
        rec,
        iri(vocab::DATE_CREATED),
        Value::str(&*m.date_created),
        all,
    )?;
    let signed = String::from_utf8(a.decoded.message_jcs.clone())
        .map_err(|_| tiramemsu::Error::custom("message is not UTF-8"))?;
    tx.assert(rec, iri(vocab::SIGNED_MESSAGE), Value::str(signed), all)?;
    tx.assert(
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
    let all = Valid::ALWAYS;
    if a.author.ok {
        tx.assert(
            rec,
            iri(vocab::AUTHOR_SIGNATURE),
            Value::str("verified"),
            all,
        )?;
    }
    if let Some(vm) = &a.author.method {
        tx.assert(rec, iri(vocab::VERIFICATION_METHOD), Value::str(&**vm), all)?;
    }
    let witness = serde_json::to_value(&a.witness).unwrap_or(Json::Null);
    tx.assert(
        rec,
        iri(vocab::ADMITTED_UNDER),
        Value::str(jcs_string(&witness)),
        all,
    )?;
    tx.assert(
        rec,
        iri(vocab::ADMITTED_PROTOCOL),
        Value::str(&*a.decoded.message.protocol.hash),
        all,
    )?;
    if let Witness::GrantChain { ids } = &a.witness {
        for g in ids {
            tx.assert(rec, iri(vocab::ADMITTED_GRANT), Value::str(&**g), all)?;
        }
    }
    for l in &a.layers {
        tx.assert(rec, iri(&l.predicate), Value::str(&*l.value), all)?;
    }
    if let Some(p) = &a.proofs {
        for c in &p.checks {
            let v = serde_json::json!({
                "index": c.index,
                "suite": c.suite,
                "cls": c.cls,
                "check": c.check,
                "method": c.method,
                "issuerBound": c.issuer_bound,
            });
            tx.assert(
                rec,
                iri(vocab::PROOF_RESULT),
                Value::str(jcs_string(&v)),
                all,
            )?;
        }
        if let Some(s) = p.strength {
            tx.assert(
                rec,
                iri(vocab::PROOF_STRENGTH),
                Value::str(model_name(&s)),
                all,
            )?;
        }
        if p.unverified {
            tx.assert(rec, iri(vocab::VERIFICATION), Value::str("unverified"), all)?;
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
                tx.assert(s, p_rev, Value::Int(at), Valid::ALWAYS)?;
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

/// Writes `timedOut` with the deadline's node time on each request record of `due` (record IRI,
/// deadline) that is a stored record and carries none yet, in one transaction; nothing is
/// retracted (protocol-definitions "Request and response pairs"). Returns how many were written
/// (no transaction when none).
///
/// # Errors
///
/// A store failure.
pub fn record_timeouts(store: &OwnerStore, due: &[(String, i64)]) -> Result<u64, IngestError> {
    let todo: Vec<(String, i64)> = {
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
    if todo.is_empty() {
        return Ok(0);
    }
    store.commit(&[], |tx| {
        for (rec, deadline) in &todo {
            tx.assert(
                iri(rec),
                iri(vocab::TIMED_OUT),
                Value::Int(*deadline),
                Valid::ALWAYS,
            )?;
        }
        Ok(())
    })?;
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
    let item = ItemWrite {
        kind: ItemKind::Record,
        iri: rec_iri.clone(),
        data: a.decoded.data.as_deref(),
        retention: a.rules.retention,
        received_at: a.now,
    };
    let mut crash = Crash::default();
    let result = store.commit(&[item], |tx| {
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
            tx.assert(&rec, iri(link), iri(&t.iri), Valid::ALWAYS)?;
        }
        crash.at("ingest:after-cascade")?;
        if let Some((quads, valid)) = &a.projection {
            project::stage(tx, &rec_iri, quads, *valid)?;
        }
        crash.at("ingest:after-projection")?;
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
