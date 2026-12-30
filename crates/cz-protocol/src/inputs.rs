//! Compiled inputs over an owner store's installed protocols (design D25): the M0 protocols, the
//! per-type rules and shapes, predicate facts, and the write check that enforces installs,
//! retired versions and reply deadlines inside ingest (the single enforcement path, D7). Grants,
//! revocations, relationships, policy, host and contexts come from a base [`CompiledInputs`].

use std::collections::BTreeMap;
use std::time::Duration;

use cz_ingest::{
    CompiledInputs, DecidedWrite, IngestError, Layer, Refusal, ShapeCheck, TypeRules, WriteCheck,
};
use cz_jsonld::{ContextStore, PinManifest};
use cz_model::{Action, Decision, Grant, Hash, Host, Protocol, Rule, Stage, Time, Vid};
use cz_store::{NodeTime, OwnerStore};

use crate::compile::{Retention, TypeSpec};
use crate::custody::relay_view;
use crate::rules;
use crate::shapes::{ShapeError, Shapes};
use crate::store::{Installed, predicate_facts, record_view};
use crate::system::{PROTOCOL_MEDIA_TYPE, PROTOCOL_PATH, PROTOCOLS_HASH, QUERY_APPROVAL_PATH};
use crate::vocab;

fn refusal(rule: &str, error: Option<String>) -> Refusal {
    Refusal {
        stage: Stage::Admission,
        rule: rule.to_string(),
        error,
    }
}

/// Ingest's type rules of a compiled type.
pub fn type_rules(t: &TypeSpec) -> TypeRules {
    TypeRules {
        data_formats: t.data_formats.clone(),
        contexts: t.contexts.clone(),
        max_size: t.max_size,
        retention: match t.retention {
            Retention::Forever => cz_store::Retention::Forever,
            Retention::Ttl(ms) => cz_store::Retention::Ttl(Duration::from_millis(ms)),
            Retention::UntilAck => cz_store::Retention::UntilAck,
        },
        custody: t.custody,
        allow_unverified: t.allow_unverified,
        required_strength: t.required_strength,
    }
}

// @tg: implements:: [[openspec:protocol-definitions#Shapes use a closed SHACL subset]] {note: "ingest shapes step"}
impl ShapeCheck for Shapes {
    fn check(&self, quads: &[oxrdf::Quad]) -> Result<(), Refusal> {
        match self.validate(quads) {
            Ok(()) => Ok(()),
            Err(ShapeError::Violation { shape }) => {
                Err(refusal(rules::SHAPE_VIOLATION, Some(shape)))
            }
            Err(ShapeError::Budget) => Err(refusal(rules::SHAPE_BUDGET, None)),
        }
    }
}

/// [`CompiledInputs`] from an owner store's installed protocols plus a base for the rest.
pub struct ProtocolInputs<'a> {
    installed: &'a Installed,
    base: &'a dyn CompiledInputs,
    protocols: Vec<Protocol>,
    rules: BTreeMap<(Hash, Vec<String>), TypeRules>,
    facts: Vec<(String, Vid)>,
}

impl<'a> ProtocolInputs<'a> {
    /// The inputs of `store`: every installed protocol (system ones included) before the base's
    /// own protocols of other hashes, and the base's facts plus the predicate facts of the
    /// installed protocols over the verified graphs.
    ///
    /// # Errors
    ///
    /// A store failure while evaluating predicates.
    pub fn new(
        store: &OwnerStore,
        installed: &'a Installed,
        base: &'a dyn CompiledInputs,
    ) -> Result<ProtocolInputs<'a>, IngestError> {
        let mut protocols = installed.model_protocols();
        for p in base.protocols() {
            if !protocols.iter().any(|q| q.hash == p.hash) {
                protocols.push(p.clone());
            }
        }
        let mut rules = BTreeMap::new();
        for p in &installed.protocols {
            for (path, t) in &p.compiled.types {
                rules.insert((p.compiled.hash.clone(), path.clone()), type_rules(t));
            }
        }
        let mut facts: Vec<(String, Vid)> = base.facts().to_vec();
        for f in predicate_facts(store, installed)? {
            if !facts.contains(&f) {
                facts.push(f);
            }
        }
        Ok(ProtocolInputs {
            installed,
            base,
            protocols,
            rules,
            facts,
        })
    }

    /// On a relay (`node` is its VID, `now` node time): every `node` type the owner's node
    /// delegation does not cover with `process` is routed as `owner` custody.
    #[must_use]
    pub fn relay(mut self, owner: &str, node: &str, now: NodeTime) -> ProtocolInputs<'a> {
        let at: Time = u64::try_from(now.0).unwrap_or(0);
        let grants: &[Grant] = self.base.grants();
        let revoked = self.base.revoked();
        self.protocols = self
            .protocols
            .iter()
            .map(|p| relay_view(p, owner, node, grants, revoked, at))
            .collect();
        for p in &self.protocols {
            for t in &p.rules {
                if let Some(r) = self.rules.get_mut(&(p.hash.clone(), t.path.clone())) {
                    r.custody = t.custody;
                }
            }
        }
        self
    }

    /// The installed protocols these inputs were built from.
    pub fn installed(&self) -> &Installed {
        self.installed
    }

    /// A named-query approval: the owner creates one for a query that an installed protocol
    /// declares, with exactly that protocol, id and hash, and deletes it to withdraw the approval.
    // @tg: implements:: [[openspec:record-queries#Named queries require approval and the query action]] {note: "stored approval"}
    fn approval_layers(&self, w: &DecidedWrite<'_>) -> Result<Vec<Layer>, Refusal> {
        let m = &w.decoded.message;
        if m.op == Action::Delete {
            return Ok(Vec::new());
        }
        let bad = |why: &str| {
            refusal(
                rules::INVALID_PROTOCOL,
                Some(format!("query approval: {why}")),
            )
        };
        if m.op != Action::Create {
            return Err(bad("approvals are created or deleted"));
        }
        let data = w.decoded.data.as_deref().ok_or_else(|| bad("no data"))?;
        let v: serde_json::Value =
            serde_json::from_slice(data).map_err(|_| bad("the data is not JSON"))?;
        let field = |k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let (Some(protocol), Some(id), Some(hash)) =
            (field("protocol"), field("id"), field("hash"))
        else {
            return Err(bad("protocol, id and hash are required"));
        };
        if v.as_object().is_none_or(|o| o.len() != 3) {
            return Err(bad("only protocol, id and hash are allowed"));
        }
        let declared = self
            .installed
            .get(&protocol)
            .filter(|_| !self.installed.is_retired(&protocol))
            .is_some_and(|c| c.queries.iter().any(|q| q.id == id && q.query.hash == hash));
        if !declared {
            return Err(bad(
                "no installed protocol declares that query with that hash",
            ));
        }
        Ok(vec![Layer {
            predicate: vocab::APPROVED_QUERY.into(),
            value: serde_json::json!([protocol, id, hash]).to_string(),
        }])
    }

    fn install_layers(&self, w: &DecidedWrite<'_>) -> Result<Vec<Layer>, Refusal> {
        let m = &w.decoded.message;
        if m.op != Action::Create || m.path != [PROTOCOL_PATH] {
            return Err(refusal(
                rules::INVALID_PROTOCOL,
                Some(
                    "protocol records are only created: a new version supersedes, and \
                     uninstalling is not supported"
                        .into(),
                ),
            ));
        }
        let (Some(data), Some(PROTOCOL_MEDIA_TYPE)) = (&w.decoded.data, m.data_format.as_deref())
        else {
            return Err(refusal(
                rules::INVALID_PROTOCOL,
                Some(format!(
                    "an install carries the document as {PROTOCOL_MEDIA_TYPE}"
                )),
            ));
        };
        let c = self
            .installed
            .check_document(data, self.base.pins())
            .map_err(|e| refusal(e.rule(), Some(e.detail().to_string())))?;
        let compiled = serde_json::to_value(&c.protocol)
            .ok()
            .and_then(|v| cz_crypto::jcs::canonicalize_value(&v).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let document = String::from_utf8(c.canonical.clone()).unwrap_or_default();
        let mut layers = vec![
            Layer {
                predicate: vocab::INSTALLED_PROTOCOL.into(),
                value: c.hash.clone(),
            },
            Layer {
                predicate: vocab::INSTALLED_URI.into(),
                value: c.uri.clone(),
            },
            Layer {
                predicate: vocab::COMPILED_PROTOCOL.into(),
                value: compiled,
            },
            Layer {
                predicate: vocab::PROTOCOL_DOCUMENT.into(),
                value: document,
            },
        ];
        if let Some(old) = &c.supersedes {
            layers.push(Layer {
                predicate: vocab::SUPERSEDES_PROTOCOL.into(),
                value: old.clone(),
            });
        }
        Ok(layers)
    }

    /// A reply (a create at the `response` path of its parent's type) needs its request as parent
    /// and must arrive before the request's deadline.
    // @tg: implements:: [[openspec:protocol-definitions#Request and response pairs]] {note: "late replies"}
    // @tg: implements:: [[openspec:mailbox#Late and unmatched replies are refused]]
    fn reply_check(&self, store: &OwnerStore, w: &DecidedWrite<'_>) -> Result<(), Refusal> {
        let m = w.message;
        if m.action != Action::Create || m.path.len() < 2 {
            return Ok(());
        }
        let parent_path = m.path.get(..m.path.len() - 1).unwrap_or_default();
        let Some(resp) = self
            .installed
            .get(&m.protocol)
            .and_then(|c| c.type_spec(parent_path))
            .and_then(|t| t.response.as_ref())
            .filter(|r| r.path == m.path)
        else {
            return Ok(());
        };
        let unknown = || refusal(rules::REPLY_UNKNOWN_REQUEST, None);
        let Some(pid) = &m.parent else {
            return Err(unknown());
        };
        let request = record_view(store, pid)
            .map_err(|e| refusal(rules::REPLY_UNKNOWN_REQUEST, Some(e.to_string())))?
            .ok_or_else(unknown)?;
        if request.protocol != m.protocol || request.path != parent_path {
            return Err(unknown());
        }
        let deadline = request
            .received_at
            .saturating_add(i64::try_from(resp.ttl_ms).unwrap_or(i64::MAX));
        if request.timed_out.is_some() || w.now.0 >= deadline {
            return Err(refusal(rules::REPLY_AFTER_TIMEOUT, None));
        }
        Ok(())
    }
}

impl WriteCheck for ProtocolInputs<'_> {
    // @tg: implements:: [[openspec:protocol-definitions#Protocols are owner-signed records]]
    // @tg: implements:: [[openspec:protocol-definitions#New versions apply to new messages only]] {note: "protocol-retired"}
    fn check(&self, store: &OwnerStore, w: &DecidedWrite<'_>) -> Result<Vec<Layer>, Refusal> {
        let mut layers = self.protocol_check(store, w)?;
        if let Some(base) = self.base.write_check() {
            layers.extend(base.check(store, w)?);
        }
        Ok(layers)
    }
}

impl ProtocolInputs<'_> {
    /// Retired versions, protocol installs (owner only, valid documents) and replies.
    fn protocol_check(
        &self,
        store: &OwnerStore,
        w: &DecidedWrite<'_>,
    ) -> Result<Vec<Layer>, Refusal> {
        let m = w.message;
        if self.installed.is_retired(&m.protocol) {
            return Err(refusal(rules::PROTOCOL_RETIRED, None));
        }
        let install = m.protocol == PROTOCOLS_HASH;
        if install && m.author != store.vid() {
            return Err(refusal(rules::INSTALL_NOT_OWNER, None));
        }
        if !matches!(w.decision, Decision::Admit { .. }) {
            return Ok(Vec::new());
        }
        if install && w.message.path == [QUERY_APPROVAL_PATH] {
            return self.approval_layers(w);
        }
        if install {
            return self.install_layers(w);
        }
        self.reply_check(store, w)?;
        Ok(Vec::new())
    }
}

impl CompiledInputs for ProtocolInputs<'_> {
    fn protocols(&self) -> &[Protocol] {
        &self.protocols
    }
    fn grants(&self) -> &[Grant] {
        self.base.grants()
    }
    fn revoked(&self) -> &[(Hash, Time)] {
        self.base.revoked()
    }
    fn relationships(&self) -> &[Vid] {
        self.base.relationships()
    }
    fn facts(&self) -> &[(String, Vid)] {
        &self.facts
    }
    fn max_depth(&self) -> u64 {
        self.base.max_depth()
    }
    fn policy(&self) -> &[Rule] {
        self.base.policy()
    }
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules> {
        self.rules
            .get(&(protocol.to_string(), path.to_vec()))
            .or_else(|| self.base.type_rules(protocol, path))
    }
    fn host(&self) -> Host {
        self.base.host()
    }
    // @tg: implements:: [[openspec:relay-host#System protocols are owner-authored only]]
    fn owner_only(&self, protocol: &str) -> bool {
        (self.base.host() == Host::Relay && crate::system::is_system_hash(protocol))
            || self.base.owner_only(protocol)
    }
    fn contexts(&self) -> &dyn ContextStore {
        self.base.contexts()
    }
    fn pins(&self) -> &PinManifest {
        self.base.pins()
    }
    fn shapes(&self, protocol: &str, path: &[String]) -> Option<&dyn cz_ingest::ShapeCheck> {
        match self
            .installed
            .get(protocol)
            .and_then(|c| c.type_spec(path))
            .and_then(|t| t.shapes.as_ref())
        {
            Some(s) => Some(s),
            None => self.base.shapes(protocol, path),
        }
    }
    fn write_check(&self) -> Option<&dyn WriteCheck> {
        Some(self)
    }
}
