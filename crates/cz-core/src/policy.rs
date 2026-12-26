//! The policy in force (design D20): policy records are ordinary records of the built-in protocol
//! `credenza:policy` at path `policy`, owner-authored, each new version an `update` of the current
//! one (a `delete` returns to the empty policy). The version applied to a message is the one
//! current at its node time `m.at`: the last version recorded at or before `m.at`. Superseded
//! versions stay in the store, so the policy in force at any past node time can be read back.
//!
//! [`PolicyInputs`] puts the policy in force in front of any [`CompiledInputs`]: its rules and
//! `maxDepth` go to `decide`, its predicates are computed by [`crate::facts`] before `decide`, its
//! post rules run through [`crate::post`], and policy records are checked before they commit
//! (`policy-owner-only`, `policy-invalid`).

use cz_ingest::{
    AdmittedRecord, CompiledInputs, Envelope, FactError, GrantHooks, Refusal, ShapeCheck,
    TypeRules, Verified, WriteCheck,
};
use cz_jsonld::{ContextStore, PinManifest};
use cz_model::{Action, Grant, Hash, Host, Protocol, Rule, Stage, Subject, Time, Vid};
use cz_policy::{
    Catalogue, CompiledPolicy, POLICY_INVALID, POLICY_OWNER_ONLY, POLICY_PATH, POLICY_PROTOCOL,
    PolicyDocument, RetentionLookup, TypeRetention, compile_with,
};
use cz_store::tiramemsu::Value;
use cz_store::{NodeTime, OwnerStore, Retention};

use crate::post::{self, Notifier};
use crate::{CoreError, facts, read};

/// One stored policy version.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyVersion {
    /// The record's IRI.
    pub record: String,
    /// The node time it was recorded (its `receivedAt`): it applies to messages with `m.at` at or
    /// after this.
    pub recorded_at: Time,
    /// `create` or `update` (a new version), or `delete` (back to the empty policy).
    pub op: Action,
    /// The document; `None` for a `delete`.
    pub document: Option<PolicyDocument>,
}

fn is_policy_path(path: &[String]) -> bool {
    matches!(path, [p] if p == POLICY_PATH)
}

/// Every policy version in the store, oldest first: by node time, then by supersession (a version
/// comes after the version it updates).
///
/// # Errors
///
/// A store failure, or a stored version whose document cannot be read back (erased content).
// @tg: implements:: [[openspec:policy-records#Policy versions supersede and are judged at node time]]
pub fn versions(store: &OwnerStore) -> Result<Vec<PolicyVersion>, CoreError> {
    let view = store.db().now();
    struct Row {
        iri: String,
        id: String,
        parent: Option<String>,
        at: Time,
        op: Action,
    }
    let mut rows: Vec<Row> = Vec::new();
    for s in read::subjects(
        &view,
        cz_ingest::vocab::PROTOCOL_URI,
        &Value::str(POLICY_PROTOCOL),
    )? {
        let Some(iri) = read::iri_of(&view, s)? else {
            continue;
        };
        let Some(id) = cz_ingest::vocab::record_id(&iri).map(str::to_string) else {
            continue;
        };
        let path: Vec<String> = read::string(read::one(&view, s, cz_ingest::vocab::PATH)?)
            .and_then(|p| serde_json::from_str(&p).ok())
            .unwrap_or_default();
        let author = read::string(read::one(&view, s, cz_ingest::vocab::AUTHOR)?);
        if !is_policy_path(&path) || author.as_deref() != Some(store.vid()) {
            continue;
        }
        let op = match read::string(read::one(&view, s, cz_ingest::vocab::OP)?).as_deref() {
            Some("create") => Action::Create,
            Some("update") => Action::Update,
            Some("delete") => Action::Delete,
            _ => continue,
        };
        let at = read::int(read::one(&view, s, cz_store::vocab::RECEIVED_AT)?).unwrap_or(0);
        rows.push(Row {
            iri,
            id,
            parent: read::string(read::one(&view, s, cz_ingest::vocab::PARENT)?),
            at: u64::try_from(at).unwrap_or(0),
            op,
        });
    }
    let depth = |r: &Row| -> usize {
        let mut d = 0usize;
        let mut cur = r.parent.clone();
        while let Some(p) = cur {
            if d > rows.len() {
                break;
            }
            d += 1;
            cur = rows
                .iter()
                .find(|x| x.id == p)
                .and_then(|x| x.parent.clone());
        }
        d
    };
    let mut keyed: Vec<(Time, usize, &Row)> = rows.iter().map(|r| (r.at, depth(r), r)).collect();
    keyed.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let mut out = Vec::with_capacity(keyed.len());
    for (_, _, r) in keyed {
        let document = if r.op == Action::Delete {
            None
        } else {
            let bytes = store
                .read_data(&r.iri)
                .map_err(|e| CoreError::PolicyUnreadable {
                    record: r.iri.clone(),
                    reason: e.to_string(),
                })?
                .unwrap_or_default();
            Some(
                PolicyDocument::from_slice(&bytes).map_err(|e| CoreError::PolicyUnreadable {
                    record: r.iri.clone(),
                    reason: e.to_string(),
                })?,
            )
        };
        out.push(PolicyVersion {
            record: r.iri.clone(),
            recorded_at: r.at,
            op: r.op,
            document,
        });
    }
    Ok(out)
}

/// The policy version current at node time `at` (the last recorded at or before `at`), or `None`
/// when there was none yet.
///
/// # Errors
///
/// As [`versions`].
pub fn version_at(store: &OwnerStore, at: Time) -> Result<Option<PolicyVersion>, CoreError> {
    Ok(versions(store)?.into_iter().rfind(|v| v.recorded_at <= at))
}

/// The compiled policy in force at node time `at`: the version current then, or the empty policy
/// when there is none (or it was deleted).
///
/// # Errors
///
/// As [`versions`], or a stored version that no longer compiles.
pub fn policy_at(
    store: &OwnerStore,
    at: Time,
    catalogue: &Catalogue,
    lookup: &dyn RetentionLookup,
) -> Result<CompiledPolicy, CoreError> {
    match version_at(store, at)? {
        Some(PolicyVersion {
            document: Some(doc),
            record,
            ..
        }) => compile_with(&doc, catalogue, lookup).map_err(|e| CoreError::PolicyUnreadable {
            record,
            reason: e.to_string(),
        }),
        _ => Ok(CompiledPolicy::empty()),
    }
}

/// The retentions of protocol types, read from compiled inputs (the type rules of each type).
pub struct InputsRetentions<'a>(pub &'a dyn CompiledInputs);

/// A store retention as the compiler compares it.
pub fn type_retention(r: Retention) -> TypeRetention {
    match r {
        Retention::Forever => TypeRetention::Forever,
        Retention::Ttl(d) => TypeRetention::Ttl {
            ms: u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        },
        Retention::UntilAck => TypeRetention::UntilAck,
    }
}

impl RetentionLookup for InputsRetentions<'_> {
    fn retentions(&self, protocol: &str, path: Option<&[String]>) -> Vec<TypeRetention> {
        let Some(p) = self.0.protocols().iter().find(|p| p.hash == protocol) else {
            return Vec::new();
        };
        p.rules
            .iter()
            .filter(|t| path.is_none_or(|x| x == t.path.as_slice()))
            .map(|t| {
                let r = self
                    .0
                    .type_rules(protocol, &t.path)
                    .map_or(TypeRules::default().retention, |r| r.retention);
                type_retention(r)
            })
            .collect()
    }
}

/// Compiled inputs with the owner's policy in force in front of `inner` (design D19–D21, D24).
pub struct PolicyInputs<'a> {
    inner: &'a dyn CompiledInputs,
    compiled: CompiledPolicy,
    catalogue: Catalogue,
    payload_predicates: Vec<String>,
    notifier: Option<&'a dyn Notifier>,
}

impl<'a> PolicyInputs<'a> {
    /// `inner` under this compiled policy.
    pub fn new(inner: &'a dyn CompiledInputs, compiled: CompiledPolicy) -> PolicyInputs<'a> {
        let catalogue = Catalogue::builtin();
        let payload_predicates = compiled
            .facts_used_at(Stage::Admission)
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| catalogue.is_admission(p))
            .fold(Vec::new(), |mut acc, p| {
                if !acc.contains(&p) {
                    acc.push(p);
                }
                acc
            });
        PolicyInputs {
            inner,
            compiled,
            catalogue,
            payload_predicates,
            notifier: None,
        }
    }

    /// `inner` under the policy in force at node time `at` in `store` (the empty policy when the
    /// owner has written none).
    ///
    /// # Errors
    ///
    /// As [`policy_at`].
    pub fn at(
        store: &OwnerStore,
        inner: &'a dyn CompiledInputs,
        at: NodeTime,
    ) -> Result<PolicyInputs<'a>, CoreError> {
        let t = u64::try_from(at.0).unwrap_or(0);
        let compiled = policy_at(store, t, &Catalogue::builtin(), &InputsRetentions(inner))?;
        Ok(PolicyInputs::new(inner, compiled))
    }

    /// Delivers the wake tokens of notification rules through `n`.
    #[must_use]
    pub fn with_notifier(mut self, n: &'a dyn Notifier) -> PolicyInputs<'a> {
        self.notifier = Some(n);
        self
    }

    /// The compiled policy in force.
    pub fn compiled(&self) -> &CompiledPolicy {
        &self.compiled
    }

    /// The `(predicate, subject)` pairs of admission predicates only post rules name: their
    /// evaluation failing must not refuse.
    fn post_only(&self) -> Vec<(String, Subject)> {
        self.compiled
            .facts_used_at(Stage::Post)
            .into_iter()
            .filter(|(p, _)| self.catalogue.is_admission(p) && !self.payload_predicates.contains(p))
            .collect()
    }

    /// `policy-owner-only` and `policy-invalid` for records of `credenza:policy` path `policy`.
    // @tg: implements:: [[openspec:policy-records#Policy is an owner-signed record]]
    fn check_policy_record(&self, store: &OwnerStore, v: &Verified<'_>) -> Result<(), Refusal> {
        if v.protocol_uri != POLICY_PROTOCOL || !is_policy_path(&v.message.path) {
            return Ok(());
        }
        let refuse = |rule: &str, error: String| Refusal {
            stage: Stage::Admission,
            rule: rule.to_string(),
            error: Some(error),
        };
        if v.message.author != store.vid() {
            return Err(refuse(
                POLICY_OWNER_ONLY,
                "policy is owner-only regardless of grants".to_string(),
            ));
        }
        if !matches!(v.message.action, Action::Create | Action::Update) {
            return Ok(());
        }
        if v.message.action == Action::Create {
            let current = version_at(store, v.message.at)
                .map_err(|e| refuse(POLICY_INVALID, e.to_string()))?;
            if current.is_some_and(|c| c.op != Action::Delete) {
                return Err(refuse(
                    POLICY_INVALID,
                    "a policy is current: write an update of it".to_string(),
                ));
            }
        }
        let Some(doc) = v.document else {
            return Err(refuse(
                POLICY_INVALID,
                "a policy record carries a JSON-LD policy document".to_string(),
            ));
        };
        let doc =
            PolicyDocument::from_value(doc).map_err(|e| refuse(POLICY_INVALID, e.to_string()))?;
        compile_with(&doc, &self.catalogue, &InputsRetentions(self.inner))
            .map(|_| ())
            .map_err(|e| refuse(POLICY_INVALID, e.to_string()))
    }
}

impl CompiledInputs for PolicyInputs<'_> {
    fn protocols(&self) -> &[Protocol] {
        self.inner.protocols()
    }
    fn grants(&self) -> &[Grant] {
        self.inner.grants()
    }
    fn revoked(&self) -> &[(Hash, Time)] {
        self.inner.revoked()
    }
    fn relationships(&self) -> &[Vid] {
        self.inner.relationships()
    }
    fn facts(&self) -> &[(String, Vid)] {
        self.inner.facts()
    }
    /// The policy's `maxDepth` (3 under the empty policy).
    // @tg: implements:: [[openspec:policy-records#Policy sets relationship and delegation settings]]
    fn max_depth(&self) -> u64 {
        self.compiled.settings.max_depth
    }
    fn policy(&self) -> &[Rule] {
        &self.compiled.policy
    }
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules> {
        self.inner.type_rules(protocol, path)
    }
    fn host(&self) -> Host {
        self.inner.host()
    }
    fn owner_only(&self, protocol: &str) -> bool {
        self.inner.owner_only(protocol)
    }
    fn contexts(&self) -> &dyn ContextStore {
        self.inner.contexts()
    }
    fn pins(&self) -> &PinManifest {
        self.inner.pins()
    }
    fn envelope_facts(
        &self,
        store: &OwnerStore,
        envelope: &Envelope<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        let mut out = self.inner.envelope_facts(store, envelope)?;
        out.extend(facts::compute_facts(
            envelope,
            None,
            &self.compiled,
            &self.catalogue,
            store,
        )?);
        Ok(out)
    }
    fn payload_predicates(&self) -> &[String] {
        &self.payload_predicates
    }
    fn payload_facts(
        &self,
        store: &OwnerStore,
        verified: &Verified<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        let mut out = self.inner.payload_facts(store, verified)?;
        let decided: Vec<(String, Subject)> = self
            .compiled
            .facts_used_at(Stage::Admission)
            .into_iter()
            .filter(|(p, _)| self.catalogue.is_admission(p))
            .collect();
        out.extend(facts::facts_for(
            &decided,
            &verified.envelope,
            Some(verified),
            &self.compiled,
            store,
        )?);
        for pair in self.post_only() {
            // Post rules never refuse: a fact that cannot be evaluated is simply absent.
            if let Ok(f) = facts::facts_for(
                core::slice::from_ref(&pair),
                &verified.envelope,
                Some(verified),
                &self.compiled,
                store,
            ) {
                out.extend(f);
            }
        }
        Ok(out)
    }
    fn check_record(&self, store: &OwnerStore, verified: &Verified<'_>) -> Result<(), Refusal> {
        self.inner.check_record(store, verified)?;
        self.check_policy_record(store, verified)
    }
    fn post_admission(&self, store: &OwnerStore, admitted: &AdmittedRecord<'_>) {
        self.inner.post_admission(store, admitted);
        post::run(store, &self.compiled, admitted, self.notifier);
    }
    // The inner inputs' grant hooks, shapes and write check pass through, so the policy can be
    // layered over grant and protocol inputs ([`crate::compose`]).
    fn grant_hooks(&self) -> Option<&dyn GrantHooks> {
        self.inner.grant_hooks()
    }
    fn shapes(&self, protocol: &str, path: &[String]) -> Option<&dyn ShapeCheck> {
        self.inner.shapes(protocol, path)
    }
    fn write_check(&self) -> Option<&dyn WriteCheck> {
        self.inner.write_check()
    }
}
