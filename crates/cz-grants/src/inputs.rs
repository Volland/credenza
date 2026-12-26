//! [`GrantInputs`]: compiled inputs whose grants and revocations come from the owner store's
//! `credenza:grants` records (design D9, D25), and the grant hooks ingest calls: presentations
//! before `decide`, the built-in write rules after it, node delegation on a relay.

use std::collections::BTreeMap;

use cz_authz::chain::find_grant;
use cz_ingest::{
    AdmittedRecord, CompiledInputs, Effect, Envelope, FactError, GrantEntry, GrantHooks, HookHalt,
    HookMessage, IngestError, ProtocolRef, Refusal, ShapeCheck, TypeRules, Verified, WriteCheck,
};
use cz_jsonld::{ContextStore, PinManifest};
use cz_model::{
    Action, Grant, GrantKind, Hash, Host, Message as ModelMessage, Protocol, Rule, State, Time,
    Vid, Witness,
};
use cz_store::{Cid, OwnerStore};

use crate::check::{check_write, may_revoke, narrower_failure, relay_shape, revoke};
use crate::credential::{GrantCredential, ParsedGrant};
use crate::node::node_may_process;
use crate::presentation::Presentation;
use crate::proof::{StoreKeys, issuer_proof_ok};
use crate::protocol::{
    self, GrantRequestDoc, PATH_DECLINE, PATH_GRANT, PATH_REQUEST, PATH_REVOCATION, RevocationDoc,
};
use crate::refusal::{GrantError, GrantRefusal};

/// A grant loaded from the owner store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedGrant {
    pub grant: Grant,
    /// The record carrying the credential.
    pub record: String,
    /// Who revoked it, when revoked.
    pub revoked_by: Option<String>,
    /// The request it answers: the parent of the record carrying it.
    pub request: Option<String>,
}

/// Compiled inputs over an owner store: the base inputs (protocols, policy, relationships, facts,
/// type rules, contexts) plus the built-in `credenza:grants` protocol, the stored grants and their
/// revocations, and the grant hooks. Reload after each write to see new grants.
pub struct GrantInputs<'a> {
    base: &'a dyn CompiledInputs,
    protocol: ProtocolRef,
    protocols: Vec<Protocol>,
    rules: BTreeMap<Vec<String>, TypeRules>,
    grants: Vec<Grant>,
    revoked: Vec<(Hash, Time)>,
    loaded: Vec<LoadedGrant>,
    max_depth: u64,
    node: Option<Vid>,
    /// Protocols the relay holds whatever the node delegation covers: the system protocols.
    held: Vec<Hash>,
}

impl<'a> GrantInputs<'a> {
    /// The inputs of `store` over `base`, with the default `credenza:grants` hash and the base's
    /// `maxDepth`.
    ///
    /// # Errors
    ///
    /// A store failure.
    // @tg: implements:: [[openspec:grant-lifecycle#Messages reference grants by hash]]
    pub fn load(store: &OwnerStore, base: &'a dyn CompiledInputs) -> Result<Self, IngestError> {
        let loaded = load_grants(store)?;
        let mut grants: Vec<Grant> = base.grants().to_vec();
        let mut revoked: Vec<(Hash, Time)> = base.revoked().to_vec();
        for l in &loaded {
            if !grants.iter().any(|g| g.id == l.grant.id) {
                grants.push(l.grant.clone());
            }
        }
        for sg in cz_ingest::stored_grants(store)? {
            if let Some(at) = sg.revoked_at.and_then(|t| u64::try_from(t).ok())
                && !revoked.iter().any(|(g, _)| *g == sg.id)
            {
                revoked.push((sg.id, at));
            }
        }
        let mut me = GrantInputs {
            base,
            protocol: protocol::default_protocol(),
            protocols: Vec::new(),
            rules: protocol::paths()
                .into_iter()
                .map(|p| (p, protocol::type_rules()))
                .collect(),
            grants,
            revoked,
            loaded,
            max_depth: base.max_depth(),
            node: None,
            held: Vec::new(),
        };
        me.compile_protocols();
        Ok(me)
    }

    fn compile_protocols(&mut self) {
        let mut ps: Vec<Protocol> = self
            .base
            .protocols()
            .iter()
            .filter(|p| p.hash != self.protocol.hash)
            .cloned()
            .collect();
        ps.push(protocol::model_protocol(&self.protocol.hash));
        self.protocols = ps;
    }

    /// Uses `hash` as the `credenza:grants` protocol hash (the release-fixed hash of the built-in
    /// document).
    #[must_use]
    pub fn with_protocol(mut self, hash: &str) -> Self {
        self.protocol.hash = hash.to_string();
        self.compile_protocols();
        self
    }

    /// Uses the policy's `maxDepth` (3 in the empty policy, [`crate::DEFAULT_MAX_DEPTH`]).
    #[must_use]
    pub fn with_max_depth(mut self, n: u64) -> Self {
        self.max_depth = n;
        self
    }

    /// On a relay: the node VID whose delegation must cover what it projects.
    #[must_use]
    pub fn with_node(mut self, node: &str) -> Self {
        self.node = Some(node.to_string());
        self
    }

    /// On a relay: protocols (hash form) projected whatever the node delegation covers, because
    /// the relay holds them for the owner: the system protocols (ADR 0010). Their writes stay
    /// owner-only by their own rules.
    #[must_use]
    pub fn with_held(mut self, hashes: &[&str]) -> Self {
        self.held = hashes.iter().map(|h| (*h).to_string()).collect();
        self
    }

    /// The `credenza:grants` protocol reference.
    pub fn grants_protocol(&self) -> &ProtocolRef {
        &self.protocol
    }

    /// The grants loaded from the store, with their records and revokers.
    pub fn loaded(&self) -> &[LoadedGrant] {
        &self.loaded
    }

    /// The decision state of these inputs for owner `owner` (no records).
    pub fn state(&self, owner: &str) -> State {
        State {
            owner: owner.to_string(),
            protocols: self.protocols.clone(),
            grants: self.grants.clone(),
            revoked: self.revoked.clone(),
            records: Vec::new(),
            relationships: self.base.relationships().to_vec(),
            facts: self.base.facts().to_vec(),
            max_depth: self.max_depth,
        }
    }
}

/// The grants of `store`, each mapped to its model grant (credentials that are gone or no longer
/// parse are skipped).
///
/// # Errors
///
/// A store failure.
pub fn load_grants(store: &OwnerStore) -> Result<Vec<LoadedGrant>, IngestError> {
    let mut out = Vec::new();
    for sg in cz_ingest::stored_grants(store)? {
        let Some(bytes) = &sg.credential else {
            continue;
        };
        let Ok(parsed) = GrantCredential::parse(bytes) else {
            continue;
        };
        if parsed.id != sg.id {
            continue;
        }
        let request = match record_cid(&sg.record) {
            Some(cid) => cz_ingest::inspect::model_record(store, &cid)?.and_then(|r| r.parent),
            None => None,
        };
        out.push(LoadedGrant {
            grant: parsed.to_model(sg.proof_ok),
            record: sg.record,
            revoked_by: sg.revoked_by,
            request,
        });
    }
    Ok(out)
}

impl CompiledInputs for GrantInputs<'_> {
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
        self.base.relationships()
    }
    fn facts(&self) -> &[(String, Vid)] {
        self.base.facts()
    }
    fn max_depth(&self) -> u64 {
        self.max_depth
    }
    fn policy(&self) -> &[Rule] {
        self.base.policy()
    }
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules> {
        if protocol == self.protocol.hash {
            self.rules.get(path)
        } else {
            self.base.type_rules(protocol, path)
        }
    }
    fn host(&self) -> Host {
        self.base.host()
    }
    fn owner_only(&self, protocol: &str) -> bool {
        self.base.owner_only(protocol)
    }
    fn contexts(&self) -> &dyn ContextStore {
        self.base.contexts()
    }
    fn pins(&self) -> &PinManifest {
        self.base.pins()
    }
    fn grant_hooks(&self) -> Option<&dyn GrantHooks> {
        Some(self)
    }
    // The base's other hooks pass through, so grant inputs can be layered over protocol inputs
    // (their shapes and write check) and under policy inputs (m1-protocols-grants-policy 5.13).
    fn envelope_facts(
        &self,
        store: &OwnerStore,
        envelope: &Envelope<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        self.base.envelope_facts(store, envelope)
    }
    fn payload_predicates(&self) -> &[String] {
        self.base.payload_predicates()
    }
    fn payload_facts(
        &self,
        store: &OwnerStore,
        verified: &Verified<'_>,
    ) -> Result<Vec<(String, Vid)>, FactError> {
        self.base.payload_facts(store, verified)
    }
    fn check_record(&self, store: &OwnerStore, verified: &Verified<'_>) -> Result<(), Refusal> {
        self.base.check_record(store, verified)
    }
    fn post_admission(&self, store: &OwnerStore, admitted: &AdmittedRecord<'_>) {
        self.base.post_admission(store, admitted);
    }
    fn shapes(&self, protocol: &str, path: &[String]) -> Option<&dyn ShapeCheck> {
        self.base.shapes(protocol, path)
    }
    fn write_check(&self) -> Option<&dyn WriteCheck> {
        self.base.write_check()
    }
}

fn entry(p: &ParsedGrant, proof_ok: bool, store: bool) -> GrantEntry {
    GrantEntry {
        id: p.id.clone(),
        credential: p.jcs.clone(),
        grant: p.to_model(proof_ok),
        store,
    }
}

fn record_cid(iri: &str) -> Option<Cid> {
    cz_ingest::vocab::record_id(iri).and_then(|c| Cid::parse(c).ok())
}

impl GrantInputs<'_> {
    fn is_grants(&self, m: &HookMessage<'_>) -> bool {
        m.message.protocol.uri == self.protocol.uri && m.message.protocol.hash == self.protocol.hash
    }

    /// First contact and relay evidence (design D11, D16).
    // @tg: implements:: [[openspec:grant-lifecycle#First contact presents the chain inline]]
    // @tg: implements:: [[openspec:grant-lifecycle#Relay grants are admitted as evidence]]
    // @tg: implements:: [[openspec:grant-lifecycle#Unresolvable issuers are refused]]
    fn present_grants(&self, m: &HookMessage<'_>) -> Result<Vec<GrantEntry>, GrantError> {
        let Some(bytes) = m.presentation else {
            return Ok(Vec::new());
        };
        let vp = Presentation::parse(bytes)?;
        let author = m.message.author.as_str();
        let has_relay = vp
            .grants
            .iter()
            .any(|g| g.credential.kind == GrantKind::Relay);
        let has_delegation = vp
            .grants
            .iter()
            .any(|g| g.credential.kind == GrantKind::Delegation);
        if has_relay {
            // The relay grant's holder is the TSP sender, and the sender signed the presentation.
            if vp.holder != m.sender {
                return Err(GrantRefusal::RelayHolderMismatch.into());
            }
            match vp.verify_holder(&StoreKeys(m.store), m.now) {
                Ok(()) => {}
                Err(GrantError::Refused(_)) => return Err(GrantRefusal::RelayHolderMismatch.into()),
                Err(e) => return Err(e),
            }
        }
        if has_delegation && vp.holder != author {
            return Err(GrantRefusal::presentation("holder is not the message author").into());
        }
        let verified = vp.verify(&StoreKeys(m.store), m.now)?;
        let mut s = m.state.clone();
        let mut out = Vec::new();
        let mut pending = Vec::new();
        for v in verified {
            if find_grant(&s, &v.grant.id).is_some() {
                continue;
            }
            match v.grant.credential.kind {
                GrantKind::Relay => {
                    let g = v.grant.to_model(v.proof_ok);
                    relay_shape(&g)?;
                    if g.grantee != vp.holder || g.issuer != author {
                        return Err(GrantRefusal::RelayHolderMismatch.into());
                    }
                    out.push(entry(&v.grant, v.proof_ok, v.proof_ok));
                }
                GrantKind::Delegation => pending.push(v),
            }
        }
        // Parents first: a grant is checked once its parent is stored or already checked.
        while !pending.is_empty() {
            let ready = pending.iter().position(|v| {
                v.grant
                    .credential
                    .parent
                    .as_deref()
                    .is_none_or(|p| find_grant(&s, p).is_some())
            });
            let Some(i) = ready else {
                return Err(GrantRefusal::NotAttenuated { field: "parent" }.into());
            };
            let v = pending.swap_remove(i);
            let g = v.grant.to_model(v.proof_ok);
            check_write(&s, &g, self.max_depth)?;
            s.grants.push(g);
            out.push(entry(&v.grant, v.proof_ok, true));
        }
        Ok(out)
    }

    /// The built-in write rule of `credenza:grants` path `grant` (design D13).
    // @tg: implements:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants]]
    // @tg: implements:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written]]
    // @tg: implements:: [[openspec:grant-lifecycle#Grant requests need owner approval]]
    fn admit_grant(&self, m: &HookMessage<'_>) -> Result<Effect, GrantError> {
        let s = m.state;
        let author = m.message.author.as_str();
        if m.message.op != Action::Create {
            return Err(GrantRefusal::NoAuthority.into());
        }
        let data = m
            .data
            .ok_or_else(|| GrantRefusal::malformed("no credential"))?;
        let parsed = GrantCredential::parse(data)?;
        if let Some(rec) = cz_ingest::grants::grant_record(m.store, &parsed.id)?
            && let Some(cid) = record_cid(&rec)
        {
            return Ok(Effect::Existing(cid));
        }
        let proof_ok = issuer_proof_ok(
            &parsed.value,
            &parsed.credential.issuer,
            &StoreKeys(m.store),
            m.now,
        )?;
        let g = parsed.to_model(proof_ok);
        if let Some(request) = m.message.parent.as_deref() {
            self.approval(m, request, &g)?;
        } else if author != s.owner {
            let delegating = g.kind == GrantKind::Delegation
                && g.issuer == author
                && g.parent
                    .as_deref()
                    .and_then(|p| find_grant(s, p))
                    .is_some_and(|p| {
                        p.kind == GrantKind::Delegation && p.grantee == author && p.scope.depth > 0
                    });
            if !delegating {
                return Err(GrantRefusal::NoAuthority.into());
            }
        }
        check_write(s, &g, self.max_depth)?;
        Ok(Effect::Grant(Box::new(entry(&parsed, proof_ok, true))))
    }

    /// An approval: the owner issues a grant as the child of a pending request, to its requester,
    /// equal to or narrower than the proposal.
    fn approval(&self, m: &HookMessage<'_>, request: &str, g: &Grant) -> Result<(), GrantError> {
        if m.message.author != m.state.owner {
            return Err(GrantRefusal::NoAuthority.into());
        }
        let (requester, doc, added_at) = self.request(m.store, request)?;
        let ttl_ms = doc.request_ttl.saturating_mul(1000);
        if u64::try_from(m.now.0).unwrap_or(0) > added_at.saturating_add(ttl_ms) {
            return Err(GrantRefusal::RequestTimedOut.into());
        }
        let answered = crate::requests::requests(m.store, &self.protocol, &self.loaded)?
            .iter()
            .any(|p| p.record.to_string() == request && p.answered);
        if answered {
            return Err(GrantRefusal::NoAuthority.into());
        }
        if g.grantee != requester {
            return Err(GrantRefusal::NotAttenuated {
                field: "credentialSubject",
            }
            .into());
        }
        let proposed = crate::credential::scope_of(&doc.scope)
            .ok_or_else(|| GrantRefusal::malformed("request: scope"))?;
        if let Some(field) = narrower_failure(&g.scope, &proposed) {
            return Err(GrantRefusal::NotAttenuated { field }.into());
        }
        Ok(())
    }

    /// The requester, document and node time of request record `id` under `credenza:grants`.
    fn request(
        &self,
        store: &OwnerStore,
        id: &str,
    ) -> Result<(String, GrantRequestDoc, u64), GrantError> {
        let cid = Cid::parse(id).map_err(|_| GrantRefusal::UnknownTarget)?;
        let Some(r) = cz_ingest::inspect::model_record(store, &cid)? else {
            return Err(GrantRefusal::UnknownTarget.into());
        };
        if r.protocol != self.protocol.hash || r.path != [PATH_REQUEST] {
            return Err(GrantRefusal::UnknownTarget.into());
        }
        let data = store
            .read_data(&cz_store::vocab::record_iri(&cid))
            .map_err(IngestError::from)?
            .ok_or(GrantRefusal::UnknownTarget)?;
        let doc = GrantRequestDoc::parse(&data)?;
        Ok((r.author, doc, r.added_at))
    }

    /// A revocation by the owner or an issuer in the chain: the whole subtree at this node time.
    // @tg: implements:: [[openspec:grant-lifecycle#Revocation is a recorded retraction]]
    // @tg: implements:: [[openspec:grant-lifecycle#Writes under a revoked grant are kept and flagged]]
    fn admit_revocation(&self, m: &HookMessage<'_>) -> Result<Effect, GrantError> {
        let data = m
            .data
            .ok_or_else(|| GrantRefusal::malformed("no revocation"))?;
        let doc = RevocationDoc::parse(data)?;
        let author = m.message.author.as_str();
        if find_grant(m.state, &doc.revokes).is_none() || !may_revoke(m.state, &doc.revokes, author)
        {
            return Err(GrantRefusal::NoAuthority.into());
        }
        let tr = u64::try_from(m.now.0).unwrap_or(0);
        let ids = revoke(m.state, &doc.revokes, tr)
            .into_iter()
            .map(|(g, _)| g)
            .collect();
        Ok(Effect::Revoke {
            ids,
            by: author.to_string(),
        })
    }
}

impl GrantHooks for GrantInputs<'_> {
    fn protocol(&self) -> &ProtocolRef {
        &self.protocol
    }

    fn present(&self, m: &HookMessage<'_>) -> Result<Vec<GrantEntry>, HookHalt> {
        Ok(self.present_grants(m)?)
    }

    fn admit(&self, m: &HookMessage<'_>, _witness: &Witness) -> Result<Effect, HookHalt> {
        if !self.is_grants(m) {
            return Ok(Effect::None);
        }
        let path: Vec<&str> = m.message.path.iter().map(String::as_str).collect();
        let r = match path.as_slice() {
            [PATH_GRANT] => self.admit_grant(m),
            [PATH_REVOCATION] => self.admit_revocation(m),
            [PATH_REQUEST] => {
                let data = m
                    .data
                    .ok_or_else(|| GrantRefusal::malformed("no request"))?;
                GrantRequestDoc::parse(data)?;
                Ok(Effect::None)
            }
            [PATH_REQUEST, PATH_DECLINE] => match m.message.parent.as_deref() {
                Some(p) => self.request(m.store, p).map(|_| Effect::None),
                None => Err(GrantRefusal::UnknownTarget.into()),
            },
            _ => Ok(Effect::None),
        };
        Ok(r?)
    }

    fn relay_may_project(&self, state: &State, m: &ModelMessage) -> bool {
        match &self.node {
            Some(_) if self.held.contains(&m.protocol) => true,
            Some(node) => node_may_process(state, node, &m.protocol, &m.path, m.at),
            None => true,
        }
    }
}
