//! The production inputs of an ingest (m1-protocols-grants-policy design D25, task 5.13): the
//! compiled inputs `cz_ingest::ingest` decides under, built fresh from the owner store for each
//! message by layering
//!
//! 1. the store's installed protocols, system protocols included ([`cz_protocol::ProtocolInputs`]),
//! 2. its `credenza:grants` grants and revocations under the release hash of the built-in
//!    document ([`cz_grants::GrantInputs`] with [`cz_protocol::GRANTS_HASH`]),
//! 3. the policy in force at the message's node time ([`PolicyInputs`]), whose `maxDepth` the grant
//!    layer uses too,
//!
//! over a [`Base`] holding what no M1 crate compiles from the store: relationships (the
//! `credenza:relationships` records arrive with `m2-relay-relationships`), host facts, the host
//! role and the pinned contexts. They replace the `CompiledInputs` test builders of
//! `m1-storage-ingest` (its design D18), which stay for tests.

use cz_grants::GrantInputs;
use cz_ingest::{CompiledInputs, IngestOutcome, MapContexts, SignedMessage, TypeRules};
use cz_jsonld::{ContextStore, PinManifest};
use cz_model::{Grant, Hash, Host, Protocol, Rule, Time, Vid};
use cz_policy::Catalogue;
use cz_protocol::{GRANTS_HASH, Installed, ProtocolInputs};
use cz_store::{NodeTime, OwnerStore};

use crate::CoreError;
use crate::policy::{InputsRetentions, PolicyInputs, policy_at};

/// The `maxDepth` a base reports; the policy in force replaces it (3 under the empty policy).
pub const BASE_MAX_DEPTH: u64 = 3;

/// The inputs under the composition that the owner store does not hold in M1: relationships, host
/// facts, the host role and the pinned contexts (the built-in ones by default). No protocol, grant
/// or policy: those come from the store.
#[derive(Debug, Clone)]
pub struct Base {
    relationships: Vec<Vid>,
    facts: Vec<(String, Vid)>,
    host: Host,
    contexts: MapContexts,
    pins: PinManifest,
}

impl Default for Base {
    fn default() -> Self {
        Base::new()
    }
}

impl Base {
    /// No relationship or fact, the core host and the built-in contexts.
    pub fn new() -> Base {
        Base {
            relationships: Vec::new(),
            facts: Vec::new(),
            host: Host::Core,
            contexts: MapContexts::builtin(),
            pins: PinManifest::builtin(),
        }
    }

    /// Adds a related VID (the relationship requirement of `decide`).
    #[must_use]
    pub fn relationship(mut self, vid: &str) -> Base {
        if !self.relationships.iter().any(|v| v == vid) {
            self.relationships.push(vid.to_string());
        }
        self
    }

    /// Adds a host fact `(predicate, subject)`.
    #[must_use]
    pub fn fact(mut self, predicate: &str, subject: &str) -> Base {
        let f = (predicate.to_string(), subject.to_string());
        if !self.facts.contains(&f) {
            self.facts.push(f);
        }
        self
    }

    /// The host role.
    #[must_use]
    pub fn host(mut self, host: Host) -> Base {
        self.host = host;
        self
    }
}

impl CompiledInputs for Base {
    fn protocols(&self) -> &[Protocol] {
        &[]
    }
    fn grants(&self) -> &[Grant] {
        &[]
    }
    fn revoked(&self) -> &[(Hash, Time)] {
        &[]
    }
    fn relationships(&self) -> &[Vid] {
        &self.relationships
    }
    fn facts(&self) -> &[(String, Vid)] {
        &self.facts
    }
    fn max_depth(&self) -> u64 {
        BASE_MAX_DEPTH
    }
    fn policy(&self) -> &[Rule] {
        &[]
    }
    fn type_rules(&self, _protocol: &str, _path: &[String]) -> Option<&TypeRules> {
        None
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
}

/// Runs `f` with the composed inputs of `store` over `base` at node time `now`: protocol inputs,
/// then grant inputs, then the policy in force at `now`. On a relay, `node` is its VID: node
/// custody types the owner's delegation does not cover are routed as owner custody, and grant
/// projection checks the delegation. Build the inputs again after every write: they are a
/// snapshot of the store.
///
/// # Errors
///
/// A store failure while loading protocols, grants or the policy, or a stored policy version that
/// no longer compiles.
// @tg: implements:: [[openspec:policy-records#Policy versions supersede and are judged at node time]] {note: "policy in force per ingest"}
// @tg: implements:: [[openspec:grant-lifecycle#Messages reference grants by hash]] {note: "store grants under the release hash"}
pub fn with_inputs<R>(
    store: &OwnerStore,
    base: &dyn CompiledInputs,
    node: Option<&str>,
    now: NodeTime,
    f: impl FnOnce(&dyn CompiledInputs) -> R,
) -> Result<R, CoreError> {
    // A relay's custody view needs the owner-to-node delegations, so its protocol layer sees the
    // store's grants.
    let delegations;
    let below: &dyn CompiledInputs = match node {
        Some(_) => {
            delegations = GrantInputs::load(store, base)?.with_protocol(GRANTS_HASH);
            &delegations
        }
        None => base,
    };
    let installed = Installed::load(store)?;
    let mut protocols = ProtocolInputs::new(store, &installed, below)?;
    if let Some(n) = node {
        protocols = protocols.relay(store.vid(), n, now);
    }
    let grants = GrantInputs::load(store, &protocols)?.with_protocol(GRANTS_HASH);
    let at = u64::try_from(now.0).unwrap_or(0);
    let compiled = policy_at(store, at, &Catalogue::builtin(), &InputsRetentions(&grants))?;
    let mut grants = grants.with_max_depth(compiled.settings.max_depth);
    if let Some(n) = node {
        let held: Vec<&str> = cz_protocol::system::SYSTEM_DOCS
            .iter()
            .map(|(_, h, _)| *h)
            .collect();
        grants = grants.with_node(n).with_held(&held);
    }
    let inputs = PolicyInputs::new(&grants, compiled);
    Ok(f(&inputs))
}

/// Ingests `signed` into `store` at node time `now` under the composed inputs over `base`
/// ([`with_inputs`]).
///
/// # Errors
///
/// As [`with_inputs`], or ingest failing without deciding (`CoreError::Ingest`).
pub fn ingest(
    store: &OwnerStore,
    signed: SignedMessage,
    base: &dyn CompiledInputs,
    node: Option<&str>,
    now: NodeTime,
) -> Result<IngestOutcome, CoreError> {
    with_inputs(store, base, node, now, |inputs| {
        cz_ingest::ingest(store, signed, inputs, now)
    })?
    .map_err(CoreError::from)
}
