//! Compiled protocol, grant and policy inputs (design D18): the M0 model's values plus a per-type
//! [`TypeRules`], from a [`CompiledInputs`] provider. Until `m1-protocols-grants-policy` compiles
//! them from documents, callers and tests build them with [`InputsBuilder`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use cz_jsonld::{BUILTIN_CONTEXTS, ContextStore, PinManifest, sha256};
use cz_model::{
    ActionRule, Custody, Decision, Grant, Hash, Host, Message as ModelMessage, Policy, Protocol,
    Rule, State, Strength, Time, TypeRule, Vid,
};
use cz_store::{Cid, NodeTime, OwnerStore, Retention};

use crate::decode::Decoded;
use crate::proofs::ProofCheck;
use crate::rules::Refusal;

/// The default `maxSize` of a type's data: 1 MiB (design D11).
pub const DEFAULT_MAX_SIZE: u64 = 1 << 20;
/// The hard ceiling of any type's `maxSize`: 64 MiB (design D11).
pub const MAX_SIZE_CEILING: u64 = 64 << 20;

/// What a protocol type requires of a message's data, beside the model's action rules.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeRules {
    /// The media types a message's `dataFormat` may name.
    pub data_formats: Vec<String>,
    /// The JSON-LD context URLs the type's data may use (each must also be pinned).
    pub contexts: Vec<String>,
    /// The largest data accepted, in bytes (at most [`MAX_SIZE_CEILING`]).
    pub max_size: u64,
    /// How long the content is kept.
    pub retention: Retention,
    /// Who holds the plaintext; mirrored into the model's `TypeRule.custody` by the builder.
    pub custody: Custody,
    /// Store and project credentials with no verified proof, flagged `verification: unverified`.
    pub allow_unverified: bool,
    /// The proof strength a credential must reach.
    pub required_strength: Strength,
}

impl Default for TypeRules {
    fn default() -> Self {
        TypeRules {
            data_formats: Vec::new(),
            contexts: Vec::new(),
            max_size: DEFAULT_MAX_SIZE,
            retention: Retention::Forever,
            custody: Custody::Node,
            allow_unverified: false,
            required_strength: Strength::Classical,
        }
    }
}

impl TypeRules {
    /// Rules accepting these media types.
    #[must_use]
    pub fn formats(mut self, formats: &[&str]) -> Self {
        self.data_formats = formats.iter().map(|s| (*s).to_string()).collect();
        self
    }

    /// Rules allowing these JSON-LD contexts.
    #[must_use]
    pub fn contexts(mut self, contexts: &[&str]) -> Self {
        self.contexts = contexts.iter().map(|s| (*s).to_string()).collect();
        self
    }

    #[must_use]
    pub fn max_size(mut self, n: u64) -> Self {
        self.max_size = n;
        self
    }

    #[must_use]
    pub fn retention(mut self, r: Retention) -> Self {
        self.retention = r;
        self
    }

    #[must_use]
    pub fn custody(mut self, c: Custody) -> Self {
        self.custody = c;
        self
    }

    #[must_use]
    pub fn allow_unverified(mut self, allow: bool) -> Self {
        self.allow_unverified = allow;
        self
    }

    #[must_use]
    pub fn required_strength(mut self, s: Strength) -> Self {
        self.required_strength = s;
        self
    }
}

/// The compiled inputs one ingest decides under: the M0 model's protocols, grants, revocations,
/// relationships, facts and policy, the type rules, the host role and the pinned contexts.
pub trait CompiledInputs {
    fn protocols(&self) -> &[Protocol];
    fn grants(&self) -> &[Grant];
    /// Grant id and the node time its revocation was recorded.
    fn revoked(&self) -> &[(Hash, Time)];
    fn relationships(&self) -> &[Vid];
    /// Results of named predicates `(predicate, vid)`.
    fn facts(&self) -> &[(String, Vid)];
    fn max_depth(&self) -> u64;
    fn policy(&self) -> &[Rule];
    /// The rules of type `path` of protocol `protocol`; `None` means [`TypeRules::default`].
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules>;
    /// Whether this node is the owner's core or a relay (`route`).
    fn host(&self) -> Host {
        Host::Core
    }
    /// Where JSON-LD context bytes come from.
    fn contexts(&self) -> &dyn ContextStore;
    /// The SHA-256 pins the context bytes must match.
    fn pins(&self) -> &PinManifest;

    /// Facts of envelope predicates for this message (policy-records "Named predicates are
    /// computed by the core"), added to [`CompiledInputs::facts`] before `decide`. Default: none.
    ///
    /// # Errors
    ///
    /// A predicate that cannot be evaluated: the message is refused by the rule that uses it, with
    /// reason `predicate-error`.
    fn envelope_facts(
        &self,
        _store: &OwnerStore,
        _envelope: &Envelope<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        Ok(Vec::new())
    }

    /// The predicates whose facts come from the verified payload. Admission rules naming one are
    /// decided after the issuer proofs, under [`CompiledInputs::payload_facts`]. Default: none.
    fn payload_predicates(&self) -> &[String] {
        &[]
    }

    /// Facts of admission predicates, from the message and its verified payload (policy-records
    /// "Admission rules see the verified payload"). Default: none.
    ///
    /// # Errors
    ///
    /// As [`CompiledInputs::envelope_facts`].
    fn payload_facts(
        &self,
        _store: &OwnerStore,
        _verified: &Verified<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        Ok(Vec::new())
    }

    /// Rules of system records checked once the message is admitted and its payload verified,
    /// before commit (e.g. `policy-owner-only`, `policy-invalid`). Default: none.
    ///
    /// # Errors
    ///
    /// The refusal, written as a receipt like any other.
    fn check_record(&self, _store: &OwnerStore, _verified: &Verified<'_>) -> Result<(), Refusal> {
        Ok(())
    }

    /// Post-admission effects, run after the admission committed (policy-records "Post-admission
    /// effects never refuse"): they cannot change the outcome. Default: none.
    fn post_admission(&self, _store: &OwnerStore, _admitted: &AdmittedRecord<'_>) {}

    /// Grant handling (presentations, the `credenza:grants` rules), when the provider has it.
    fn grant_hooks(&self) -> Option<&dyn crate::grants::GrantHooks> {
        None
    }

    /// The shapes of type `path` of protocol `protocol`, checked over the projected graph at the
    /// shapes step; `None` means no shapes (m1-protocols-grants-policy).
    fn shapes(&self, _protocol: &str, _path: &[String]) -> Option<&dyn ShapeCheck> {
        None
    }
    /// The protocol-level check of decided messages; `None` means none (m1-protocols-grants-policy).
    fn write_check(&self) -> Option<&dyn WriteCheck> {
        None
    }
    /// Whether records of `protocol` may be authored by the owner VID alone on this host: the
    /// system protocols on a relay (relay-host "System protocols are owner-authored only").
    /// Admission refuses any other author with `(admission, "system-protocol")` before `route`.
    /// Default: no protocol.
    fn owner_only(&self, protocol: &str) -> bool {
        let _ = protocol;
        false
    }
}

/// What envelope predicates see: the sender, the author, the envelope's size and node time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub sender: &'a str,
    pub author: &'a str,
    /// The size of the signed form, in bytes.
    pub size: u64,
    /// Node time of receipt.
    pub at: Time,
}

/// A message after its issuer proofs: what admission predicates and record rules see.
#[derive(Debug, Clone, Copy)]
pub struct Verified<'a> {
    pub message: &'a cz_model::Message,
    /// The URI of the message's protocol (the model message carries only its hash).
    pub protocol_uri: &'a str,
    pub data_format: Option<&'a str>,
    /// The data, when it is JSON-LD.
    pub document: Option<&'a serde_json::Value>,
    /// Every issuer proof checked, as stored in `proofResult` layers.
    pub proofs: &'a [ProofCheck],
    /// The strength `acceptInbound` gave the proofs of a credential or presentation.
    pub strength: Option<Strength>,
    /// A credential admitted with no verified proof (`verification: unverified`).
    pub unverified: bool,
    pub envelope: Envelope<'a>,
}

/// A predicate that could not be evaluated (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("predicate {predicate}: {reason}")]
pub struct FactError {
    pub predicate: String,
    pub reason: String,
}

/// An admitted, committed message, as post-admission effects see it.
#[derive(Debug, Clone, Copy)]
pub struct AdmittedRecord<'a> {
    pub record: Cid,
    pub message: &'a cz_model::Message,
    /// The signed form as received (receipts of failed effects name its CID and size).
    pub payload: &'a [u8],
    /// Every fact the decision used.
    pub facts: &'a [(String, Vid)],
    pub now: NodeTime,
}

/// A type's shapes (m1-protocols-grants-policy, protocol-definitions "Shapes use a closed SHACL
/// subset"), run at the shapes step over the quads the data projects to.
pub trait ShapeCheck {
    /// `Err` is the refusal: rule `shape-violation` with the shape id as its error, or
    /// `shape-budget`.
    fn check(&self, quads: &[oxrdf::Quad]) -> Result<(), Refusal>;
}

/// What a [`WriteCheck`] sees: the decoded message, its model form, what `decide` (or `route`)
/// decided, and node time.
pub struct DecidedWrite<'a> {
    pub decoded: &'a Decoded,
    pub message: &'a ModelMessage,
    pub decision: &'a Decision,
    pub now: NodeTime,
}

/// A statement `(record, predicate, value)` written with the admitted record's layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    pub predicate: String,
    pub value: String,
}

/// The protocol-level check of a decided message (m1-protocols-grants-policy): protocol installs,
/// retired versions and reply deadlines. It runs right after `decide`, on an admission or on a
/// refusal at stage `admission` for `unknown-protocol`, `unknown-path` or `no-authority`. It may
/// refuse an admission, or replace such a refusal by a more specific one; it never admits. On an
/// admission it returns the layers to write with the record.
pub trait WriteCheck {
    /// # Errors
    ///
    /// The refusal, written as a receipt like any other.
    fn check(&self, store: &OwnerStore, write: &DecidedWrite<'_>) -> Result<Vec<Layer>, Refusal>;
}

/// Why compiled inputs were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InputsError {
    /// A type's rules break a hard limit, such as `maxSize` above 64 MiB.
    #[error("invalid protocol {protocol}: {reason}")]
    InvalidProtocol { protocol: String, reason: String },
}

/// Context bytes in memory: the built-in contexts plus any added.
#[derive(Debug, Clone, Default)]
pub struct MapContexts {
    docs: BTreeMap<String, Vec<u8>>,
}

impl MapContexts {
    /// The contexts compiled into `cz-jsonld`.
    pub fn builtin() -> Self {
        let mut m = MapContexts::default();
        for (url, bytes, _) in BUILTIN_CONTEXTS {
            m.docs.insert((*url).to_string(), bytes.to_vec());
        }
        m
    }

    pub fn insert(&mut self, url: &str, bytes: &[u8]) {
        self.docs.insert(url.to_string(), bytes.to_vec());
    }
}

impl ContextStore for MapContexts {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>> {
        self.docs.get(url).map(|d| Cow::Borrowed(d.as_slice()))
    }
}

/// Inputs held in memory, made by [`InputsBuilder`].
#[derive(Debug, Clone)]
pub struct StaticInputs {
    protocols: Vec<Protocol>,
    rules: BTreeMap<(Hash, Vec<String>), TypeRules>,
    grants: Vec<Grant>,
    revoked: Vec<(Hash, Time)>,
    relationships: Vec<Vid>,
    facts: Vec<(String, Vid)>,
    max_depth: u64,
    policy: Policy,
    host: Host,
    contexts: MapContexts,
    pins: PinManifest,
    owner_only: Vec<Hash>,
}

impl StaticInputs {
    /// A builder with no protocol, grant or policy, `maxDepth` 3, the core host and the built-in
    /// contexts.
    pub fn builder() -> InputsBuilder {
        InputsBuilder::new()
    }
}

impl CompiledInputs for StaticInputs {
    fn protocols(&self) -> &[Protocol] {
        &self.protocols
    }
    fn grants(&self) -> &[Grant] {
        &self.grants
    }
    fn revoked(&self) -> &[(Hash, Time)] {
        &self.revoked
    }
    fn relationships(&self) -> &[Vid] {
        &self.relationships
    }
    fn facts(&self) -> &[(String, Vid)] {
        &self.facts
    }
    fn max_depth(&self) -> u64 {
        self.max_depth
    }
    fn policy(&self) -> &[Rule] {
        &self.policy
    }
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules> {
        self.rules.get(&(protocol.to_string(), path.to_vec()))
    }
    fn host(&self) -> Host {
        self.host
    }
    fn contexts(&self) -> &dyn ContextStore {
        &self.contexts
    }
    fn pins(&self) -> &PinManifest {
        &self.pins
    }
    fn owner_only(&self, protocol: &str) -> bool {
        self.owner_only.iter().any(|p| p == protocol)
    }
}

/// Builds [`StaticInputs`] (the test builders of design D18).
#[derive(Debug, Clone)]
pub struct InputsBuilder {
    inner: StaticInputs,
}

impl Default for InputsBuilder {
    fn default() -> Self {
        InputsBuilder::new()
    }
}

fn path_of(path: &[&str]) -> Vec<String> {
    path.iter().map(|s| (*s).to_string()).collect()
}

impl InputsBuilder {
    pub fn new() -> Self {
        InputsBuilder {
            inner: StaticInputs {
                protocols: Vec::new(),
                rules: BTreeMap::new(),
                grants: Vec::new(),
                revoked: Vec::new(),
                relationships: Vec::new(),
                facts: Vec::new(),
                max_depth: 3,
                policy: Vec::new(),
                host: Host::Core,
                contexts: MapContexts::builtin(),
                pins: PinManifest::builtin(),
                owner_only: Vec::new(),
            },
        }
    }

    /// The protocols, grants, revocations, relationships, facts, `maxDepth` and policy of a model
    /// state (its owner and records come from the store instead). Every type gets the default
    /// [`TypeRules`] with the model's custody.
    pub fn from_state(state: &State, policy: &Policy) -> Self {
        let mut b = InputsBuilder::new();
        for p in &state.protocols {
            b = b.protocol(p.clone());
        }
        b.inner.grants = state.grants.clone();
        b.inner.revoked = state.revoked.clone();
        b.inner.relationships = state.relationships.clone();
        b.inner.facts = state.facts.clone();
        b.inner.max_depth = state.max_depth;
        b.inner.policy = policy.clone();
        b
    }

    /// Adds a compiled protocol; each of its types gets the default rules with its custody.
    #[must_use]
    pub fn protocol(mut self, p: Protocol) -> Self {
        for t in &p.rules {
            self.inner
                .rules
                .entry((p.hash.clone(), t.path.clone()))
                .or_insert_with(|| TypeRules::default().custody(t.custody));
        }
        self.inner.protocols.push(p);
        self
    }

    /// Adds type `path` to protocol `protocol` (creating the protocol) with these action rules and
    /// type rules; the model type's custody is the rules' custody.
    #[must_use]
    pub fn type_(
        mut self,
        protocol: &str,
        path: &[&str],
        actions: Vec<ActionRule>,
        rules: TypeRules,
    ) -> Self {
        let path = path_of(path);
        let t = TypeRule {
            path: path.clone(),
            custody: rules.custody,
            actions,
        };
        match self.inner.protocols.iter_mut().find(|p| p.hash == protocol) {
            Some(p) => {
                p.rules.retain(|r| r.path != path);
                p.rules.push(t);
            }
            None => self.inner.protocols.push(Protocol {
                hash: protocol.to_string(),
                rules: vec![t],
            }),
        }
        self.inner.rules.insert((protocol.to_string(), path), rules);
        self
    }

    /// Replaces the rules of an existing type, mirroring custody into the model type.
    #[must_use]
    pub fn rules(mut self, protocol: &str, path: &[&str], rules: TypeRules) -> Self {
        let path = path_of(path);
        if let Some(p) = self.inner.protocols.iter_mut().find(|p| p.hash == protocol) {
            for t in p.rules.iter_mut().filter(|t| t.path == path) {
                t.custody = rules.custody;
            }
        }
        self.inner.rules.insert((protocol.to_string(), path), rules);
        self
    }

    #[must_use]
    pub fn grant(mut self, g: Grant) -> Self {
        self.inner.grants.push(g);
        self
    }

    /// Records the revocation of grant `id` at node time `at`.
    #[must_use]
    pub fn revoke(mut self, id: &str, at: Time) -> Self {
        self.inner.revoked.push((id.to_string(), at));
        self
    }

    #[must_use]
    pub fn relationship(mut self, vid: &str) -> Self {
        self.inner.relationships.push(vid.to_string());
        self
    }

    #[must_use]
    pub fn fact(mut self, predicate: &str, vid: &str) -> Self {
        self.inner
            .facts
            .push((predicate.to_string(), vid.to_string()));
        self
    }

    #[must_use]
    pub fn max_depth(mut self, n: u64) -> Self {
        self.inner.max_depth = n;
        self
    }

    #[must_use]
    pub fn policy_rule(mut self, r: Rule) -> Self {
        self.inner.policy.push(r);
        self
    }

    #[must_use]
    pub fn host(mut self, h: Host) -> Self {
        self.inner.host = h;
        self
    }

    /// Makes `protocol` owner-authored only ([`CompiledInputs::owner_only`]).
    pub fn owner_only(mut self, protocol: &str) -> Self {
        self.inner.owner_only.push(protocol.to_string());
        self
    }

    /// Adds a context document and pins it by the SHA-256 of these bytes.
    #[must_use]
    pub fn context(mut self, url: &str, bytes: &[u8]) -> Self {
        self.inner.contexts.insert(url, bytes);
        self.inner.pins = self.inner.pins.with(url, sha256(bytes));
        self
    }

    /// Checks the hard limits and returns the inputs.
    ///
    /// # Errors
    ///
    /// `InvalidProtocol` when a type's `maxSize` exceeds [`MAX_SIZE_CEILING`].
    pub fn build(self) -> Result<StaticInputs, InputsError> {
        for ((protocol, path), r) in &self.inner.rules {
            if r.max_size > MAX_SIZE_CEILING {
                return Err(InputsError::InvalidProtocol {
                    protocol: protocol.clone(),
                    reason: format!(
                        "type {} declares maxSize {} above the {} ceiling",
                        path.join("/"),
                        r.max_size,
                        MAX_SIZE_CEILING
                    ),
                });
            }
        }
        Ok(self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cz_model::{Action, Who};

    fn anyone_creates() -> Vec<ActionRule> {
        vec![ActionRule {
            who: Who::Anyone,
            can: vec![Action::Create],
        }]
    }

    #[test]
    fn inputs_builder_mirrors_custody_and_defaults() {
        let i = StaticInputs::builder()
            .type_(
                "P",
                &["diary"],
                anyone_creates(),
                TypeRules::default().custody(Custody::Owner),
            )
            .relationship("did:x:bob")
            .build()
            .unwrap();
        assert_eq!(i.protocols().len(), 1);
        assert_eq!(i.protocols()[0].rules[0].custody, Custody::Owner);
        let r = i.type_rules("P", &["diary".to_string()]).unwrap();
        assert_eq!(r.max_size, DEFAULT_MAX_SIZE);
        assert_eq!(r.required_strength, Strength::Classical);
        assert!(i.type_rules("P", &["other".to_string()]).is_none());
        assert_eq!(i.relationships(), ["did:x:bob".to_string()]);
        assert_eq!(i.host(), Host::Core);
        assert!(
            i.contexts()
                .get("https://www.w3.org/ns/credentials/v2")
                .is_some()
        );
    }

    #[test]
    fn inputs_refuse_max_size_above_ceiling() {
        let ok = StaticInputs::builder()
            .type_(
                "P",
                &["blob"],
                anyone_creates(),
                TypeRules::default().max_size(MAX_SIZE_CEILING),
            )
            .build();
        assert!(ok.is_ok());
        let too_big = StaticInputs::builder()
            .type_(
                "P",
                &["blob"],
                anyone_creates(),
                TypeRules::default().max_size(MAX_SIZE_CEILING + 1),
            )
            .build();
        assert!(matches!(too_big, Err(InputsError::InvalidProtocol { .. })));
    }

    #[test]
    fn inputs_from_state_keep_model_values() {
        let state = State {
            owner: "did:x:alice".into(),
            protocols: vec![Protocol {
                hash: "P1".into(),
                rules: vec![TypeRule {
                    path: vec!["post".into()],
                    custody: Custody::Owner,
                    actions: anyone_creates(),
                }],
            }],
            grants: vec![],
            revoked: vec![("g1".into(), 5)],
            records: vec![],
            relationships: vec!["did:x:bob".into()],
            facts: vec![("kyc".into(), "did:x:bob".into())],
            max_depth: 7,
        };
        let i = InputsBuilder::from_state(&state, &vec![]).build().unwrap();
        assert_eq!(i.protocols(), state.protocols.as_slice());
        assert_eq!(i.revoked(), state.revoked.as_slice());
        assert_eq!(i.facts(), state.facts.as_slice());
        assert_eq!(i.max_depth(), 7);
        assert_eq!(
            i.type_rules("P1", &["post".to_string()]).unwrap().custody,
            Custody::Owner
        );
    }

    #[test]
    fn inputs_context_is_pinned_by_its_bytes() {
        let i = StaticInputs::builder()
            .context("https://example.org/ctx", br#"{"@context":{}}"#)
            .build()
            .unwrap();
        assert_eq!(
            i.pins().get("https://example.org/ctx"),
            Some(&sha256(br#"{"@context":{}}"#))
        );
    }
}
