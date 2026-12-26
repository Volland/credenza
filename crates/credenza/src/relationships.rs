//! Relationships, onboarding and offboarding through the facade (m2-relay-relationships task
//! 7.1).
//!
//! The owner's core steps its own relationship book as host `owner`: [`Store::relationship_request`],
//! [`Store::relationship_approve`], [`Store::relationship_decline`], [`Store::relationship_cancel`]
//! and [`Store::relationship_block`], and [`Store::relationship_receive`] for a peer's request,
//! accept or cancel addressed to the owner. Every step writes its receipt in the owner file
//! through ingest; when it asks for a TSP message (a request, an accept or a cancel), the result
//! carries it sealed with the owner's party for the host to send. Each request's TSP thread digest
//! is kept on the peer's entry, so a later accept or cancel naming it opens in a fresh endpoint.
//!
//! [`OwnerDid::onboard_payload`] builds the relay's closed `onboard` payload (the owner's log,
//! signed for import, and the node delegation write) and [`OwnerDid::offboard_payload`] the
//! revocation that offboards; the host sends both to the relay's node VID over TSP.

use cz_model::relationship::{Actor, Book, Event, Mode, Receipt, Result as StepResult};
use cz_relationship::machine::{state_name, state_of, step};
use cz_relationship::store::{load, record, record_thread, thread_of};
use cz_relationship::tsp::{Control, Effect, control_of, effects, event};
use cz_store::NodeTime;
use cz_tsp::keys::TspKeys;
use cz_tsp::relationship::{Endpoint, request_thread};

use crate::store::{
    DidSource, GrantSpec, Inputs, Store, signed_grant_write, signed_revocation_write,
};
use crate::tsp::{DidFetch, OwnerDid, Resolver, TspParty};
use crate::{CompositeKey, CredenzaError};

/// What a relationship step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipResult {
    /// The peer VID whose entry the step concerns.
    pub peer: String,
    /// Whether the step changed the book (`applied`) or was `ignored` with `rule`.
    pub applied: bool,
    /// The peer's state after the step: `none`, `requested`, `pending`, `accepted`, `declined`
    /// or `cancelled`.
    pub state: String,
    pub rule: Option<String>,
    /// The IRI of the receipt in the owner file; `None` for a message that did not open as a
    /// relationship control message from its sender, which records nothing.
    pub receipt: Option<String>,
    /// The TSP message the step sends to the peer, sealed with the owner's party: a request, an
    /// accept or a cancel.
    pub envelope: Option<Vec<u8>>,
}

/// The rule of a message that is not an authenticated relationship control message.
pub const NOT_A_RELATIONSHIP_MESSAGE: &str = "not-a-relationship-message";

fn book_mode(m: &cz_policy::compile::Mode) -> Mode {
    match m {
        cz_policy::compile::Mode::Auto => Mode::Auto,
        cz_policy::compile::Mode::VpGated { predicate } => Mode::VpGated {
            pred: predicate.clone(),
        },
        cz_policy::compile::Mode::OwnerApproved => Mode::OwnerApproved,
    }
}

fn node_time(now_ms: i64) -> Result<(NodeTime, u64), CredenzaError> {
    let at = u64::try_from(now_ms)
        .map_err(|_| CredenzaError::DecodeError(format!("{now_ms} is not a node time")))?;
    Ok((NodeTime(now_ms), at))
}

fn sealing(e: cz_tsp::seal::SealError) -> CredenzaError {
    CredenzaError::from(e)
}

/// A step and what it asks the host to send.
struct Stepped {
    before: Book,
    after: Book,
    event: Event,
    receipt: Receipt,
    effects: Vec<Effect>,
}

impl Store {
    fn owner_party<'a>(
        &self,
        owner: &'a TspParty,
    ) -> Result<&'a cz_tsp::keys::Party, CredenzaError> {
        if owner.party().vid() != self.owner_store().vid() {
            return Err(CredenzaError::DidInvalid(format!(
                "{} is not the owner of this store",
                owner.party().vid()
            )));
        }
        Ok(owner.party())
    }

    /// The book under the policy in force at `now` over `inputs`.
    fn book(&self, inputs: Option<&Inputs>, now: NodeTime) -> Result<Book, CredenzaError> {
        let store = self.owner_store();
        let empty = cz_core::Base::new();
        let base: &dyn cz_ingest::CompiledInputs = match inputs {
            Some(i) => i.compiled(),
            None => &empty,
        };
        let settings = cz_core::PolicyInputs::at(store, base, now)?
            .compiled()
            .settings
            .clone();
        Ok(load(
            store,
            store.vid(),
            book_mode(&settings.mode),
            settings.node_may_accept,
            settings.cooldown,
        )?)
    }

    fn step_owner(
        &self,
        e: Event,
        inputs: Option<&Inputs>,
        now: NodeTime,
        at: u64,
    ) -> Result<Stepped, CredenzaError> {
        let before = self.book(inputs, now)?;
        let (after, receipt) = step(&before, Actor::Owner, at, &e);
        let effects = effects(&before, &e, &receipt);
        Ok(Stepped {
            before,
            after,
            event: e,
            receipt,
            effects,
        })
    }

    /// Writes the step's receipt and, when given, the request's thread; returns the result.
    fn commit_step(
        &self,
        s: &Stepped,
        thread: Option<&[u8; 32]>,
        envelope: Option<Vec<u8>>,
    ) -> Result<RelationshipResult, CredenzaError> {
        let store = self.owner_store();
        let iri = record(
            store,
            Actor::Owner,
            &s.event,
            &s.before,
            &s.after,
            &s.receipt,
        )?;
        let applied = matches!(s.receipt.result, StepResult::Applied { .. });
        if let (true, Some(t)) = (applied, thread) {
            record_thread(store, &s.receipt.peer, t)?;
        }
        Ok(RelationshipResult {
            peer: s.receipt.peer.clone(),
            applied,
            state: state_name(state_of(&s.after, &s.receipt.peer)).to_owned(),
            rule: match &s.receipt.result {
                StepResult::Ignored { rule } => Some(rule.clone()),
                StepResult::Applied { .. } => None,
            },
            receipt: Some(iri),
            envelope: if applied { envelope } else { None },
        })
    }

    fn resolve_keys(
        &self,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        vid: &str,
        at: u64,
    ) -> Result<TspKeys, CredenzaError> {
        Ok(resolver.with(fetch, |r| r.resolve(vid, at, false))?.keys)
    }

    /// The thread recorded for `peer`, which a message about an existing relationship needs.
    fn thread(&self, peer: &str) -> Result<[u8; 32], CredenzaError> {
        thread_of(self.owner_store(), peer)?.ok_or_else(|| {
            CredenzaError::DecodeError(format!("no relationship request is recorded for {peer}"))
        })
    }

    /// The state of the owner's relationship with `peer` in this store.
    pub fn relationship_state(&self, peer: &str) -> Result<String, CredenzaError> {
        let store = self.owner_store();
        let book = load(store, store.vid(), Mode::OwnerApproved, false, 0)?;
        Ok(state_name(state_of(&book, peer)).to_owned())
    }

    /// The owner asks `peer` for a relationship at node time `now_ms`: steps `request`, and when
    /// it applies returns the TSP request sealed with `owner`'s party, `peer` resolved through
    /// `resolver` and `fetch`. The relationship forms when the peer's accept arrives
    /// ([`Store::relationship_receive`]).
    // @tg: implements:: [[openspec:relationships#Outbound requests complete only on the peer's accept]] {note: "facade"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn relationship_request(
        &self,
        owner: &TspParty,
        peer: &str,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let party = self.owner_party(owner)?;
        let (now, at) = node_time(now_ms)?;
        let s = self.step_owner(
            Event::Request {
                peer: peer.to_owned(),
            },
            inputs,
            now,
            at,
        )?;
        if !s
            .effects
            .iter()
            .any(|f| matches!(f, Effect::SendRequest { .. }))
        {
            return self.commit_step(&s, None, None);
        }
        let keys = self.resolve_keys(resolver, fetch, peer, at)?;
        let endpoint = Endpoint::new(party).map_err(sealing)?;
        endpoint.know(&keys).map_err(sealing)?;
        let (bytes, thread) = endpoint.request_with_thread(peer).map_err(sealing)?;
        self.commit_step(&s, Some(&thread), Some(bytes))
    }

    /// Receives, as the owner's core, `envelope`: a relationship request, accept or cancel from
    /// `peer` sent to the owner VID, at node time `now_ms`. `peer` is the VID the message is
    /// claimed to come from (TSP introduces a requester by a long-form VID; the book names it by
    /// its own), resolved through `resolver` and `fetch`. A message that does not open with
    /// `peer`'s keys, or is no relationship control message from it, records nothing
    /// (relationships "Control messages must be authenticated"). An accepted request answers with
    /// the TSP accept in the result.
    // @tg: implements:: [[openspec:relationships#Control messages must be authenticated]] {note: "facade"}
    // @tg: implements:: [[openspec:relationships#Inbound requests follow the acceptance mode]] {note: "facade, host owner"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn relationship_receive(
        &self,
        owner: &TspParty,
        peer: &str,
        envelope: &[u8],
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let party = self.owner_party(owner)?;
        let (now, at) = node_time(now_ms)?;
        let not_one = || RelationshipResult {
            peer: peer.to_owned(),
            applied: false,
            state: String::new(),
            rule: Some(NOT_A_RELATIONSHIP_MESSAGE.to_owned()),
            receipt: None,
            envelope: None,
        };
        if cz_tsp::envelope::probe(envelope, &cz_tsp::Limits::default(), at).is_err() {
            return Ok(not_one());
        }
        let keys = self.resolve_keys(resolver, fetch, peer, at)?;
        let book = self.book(inputs, now)?;
        let endpoint = Endpoint::new(party).map_err(sealing)?;
        endpoint.know(&keys).map_err(sealing)?;
        let recorded = thread_of(self.owner_store(), &keys.vid)?;
        if let Some(t) = recorded {
            let restored =
                if state_of(&book, &keys.vid) == cz_model::relationship::RState::Requested {
                    endpoint.relate_requested(&keys.vid, t)
                } else {
                    endpoint.relate(&keys.vid, t)
                };
            restored.map_err(sealing)?;
        }
        let opened = endpoint.open(envelope, |m| {
            (
                control_of(m, &book, |d| {
                    (Some(*d) == recorded).then(|| keys.vid.clone())
                }),
                request_thread(m),
            )
        });
        let Ok((Some(control), thread)) = opened else {
            return Ok(not_one());
        };
        // the sender must be the peer the control message names, or the VID TSP introduced it by
        let named = match &control {
            Control::Request { peer, .. } | Control::Accept { peer } | Control::Cancel { peer } => {
                peer.clone()
            }
        };
        if !endpoint.is_peer(&named, &keys) {
            return Ok(not_one());
        }
        let control = match control {
            Control::Request { outer, .. } => Control::Request {
                peer: keys.vid.clone(),
                outer,
            },
            Control::Accept { .. } => Control::Accept {
                peer: keys.vid.clone(),
            },
            c @ Control::Cancel { .. } => c,
        };
        let s = self.step_owner(event(control, true, None), inputs, now, at)?;
        let accept = match (
            s.effects.iter().find_map(|f| match f {
                Effect::SendAccept { peer, outer: None } => Some(peer.clone()),
                _ => None,
            }),
            thread,
        ) {
            (Some(peer), Some(t)) => Some(endpoint.accept(&peer, t).map_err(sealing)?),
            _ => None,
        };
        self.commit_step(&s, thread.as_ref(), accept)
    }

    /// The owner approves `peer`'s pending request at node time `now_ms`; the result carries the
    /// TSP accept, sealed with `owner`'s party.
    // @tg: implements:: [[openspec:relationships#Pending requests are approved or declined]] {note: "facade approve"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn relationship_approve(
        &self,
        owner: &TspParty,
        peer: &str,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let party = self.owner_party(owner)?;
        let (now, at) = node_time(now_ms)?;
        let s = self.step_owner(
            Event::Approve {
                peer: peer.to_owned(),
                by: Actor::Owner,
            },
            inputs,
            now,
            at,
        )?;
        if !s
            .effects
            .iter()
            .any(|f| matches!(f, Effect::SendAccept { outer: None, .. }))
        {
            return self.commit_step(&s, None, None);
        }
        let thread = self.thread(peer)?;
        let keys = self.resolve_keys(resolver, fetch, peer, at)?;
        let endpoint = Endpoint::new(party).map_err(sealing)?;
        endpoint.know(&keys).map_err(sealing)?;
        let accept = endpoint.accept(peer, thread).map_err(sealing)?;
        self.commit_step(&s, None, Some(accept))
    }

    /// The owner declines `peer`'s pending request at node time `now_ms`. TSP has no decline
    /// message: the peer is not told.
    // @tg: implements:: [[openspec:relationships#Pending requests are approved or declined]] {note: "facade decline"}
    pub fn relationship_decline(
        &self,
        peer: &str,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let (now, at) = node_time(now_ms)?;
        let s = self.step_owner(
            Event::Decline {
                peer: peer.to_owned(),
            },
            inputs,
            now,
            at,
        )?;
        self.commit_step(&s, None, None)
    }

    /// The owner cancels its relationship with `peer` at node time `now_ms`, and with every
    /// pairwise VID nested under it. When the relationship was live the result carries the TSP
    /// cancel, sealed with `owner`'s party.
    // @tg: implements:: [[openspec:relationships#Cancel ends a relationship immediately]] {note: "facade, owner cancel"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn relationship_cancel(
        &self,
        owner: &TspParty,
        peer: &str,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let event = Event::Cancel {
            peer: peer.to_owned(),
        };
        self.ending(owner, event, peer, resolver, fetch, inputs, now_ms)
    }

    /// The owner blocks `peer` at node time `now_ms`: a live relationship is cancelled (the result
    /// carries the TSP cancel), and requests, accepts and approvals from `peer` are ignored until
    /// it is unblocked.
    // @tg: implements:: [[openspec:relationships#Blocked VIDs never reach accepted]] {note: "facade"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn relationship_block(
        &self,
        owner: &TspParty,
        peer: &str,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let event = Event::Block {
            peer: peer.to_owned(),
        };
        self.ending(owner, event, peer, resolver, fetch, inputs, now_ms)
    }

    #[allow(clippy::too_many_arguments)]
    fn ending(
        &self,
        owner: &TspParty,
        event: Event,
        peer: &str,
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<RelationshipResult, CredenzaError> {
        let party = self.owner_party(owner)?;
        let (now, at) = node_time(now_ms)?;
        let s = self.step_owner(event, inputs, now, at)?;
        let sends = s
            .effects
            .iter()
            .any(|f| matches!(f, Effect::SendCancel { peer: p } if p == peer));
        if !sends {
            return self.commit_step(&s, None, None);
        }
        let thread = self.thread(peer)?;
        let keys = self.resolve_keys(resolver, fetch, peer, at)?;
        let endpoint = Endpoint::new(party).map_err(sealing)?;
        endpoint.know(&keys).map_err(sealing)?;
        endpoint.relate(peer, thread).map_err(sealing)?;
        let cancel = endpoint.cancel(peer).map_err(sealing)?;
        self.commit_step(&s, None, Some(cancel))
    }
}

impl OwnerDid {
    /// The relay's `onboard` payload (relay-host "Owners onboard over TSP with a node
    /// delegation"): this DID's log, signed for import with `assertion_key`, and the signed
    /// `credenza:grants` write of `delegation` (issued by this DID to the relay's node VID, with
    /// `process` and `read`) at node time `now_ms`. Binary values are multibase base64url; there
    /// is no field for key material. The host sends it to the relay's node VID over TSP.
    // @tg: implements:: [[openspec:relay-host#Owners onboard over TSP with a node delegation]] {note: "facade payload"}
    pub fn onboard_payload(
        &self,
        assertion_key: &CompositeKey,
        delegation: &GrantSpec,
        now_ms: i64,
    ) -> Result<Vec<u8>, CredenzaError> {
        let did = self.did();
        if delegation.issuer != did {
            return Err(CredenzaError::DidInvalid(format!(
                "the delegation is issued by {}, not {did}",
                delegation.issuer
            )));
        }
        let log = self.log();
        let import_signature =
            assertion_key.sign(&DidSource::webvh(&log, None).import_request()?)?;
        let (_, grant_write) = signed_grant_write(assertion_key, delegation, now_ms)?;
        let payload = serde_json::json!({
            "didLog": cz_ingest::encode_base64url(&log),
            "importSignature": import_signature,
            "grantWrite": cz_ingest::encode_base64url(&grant_write),
        });
        serde_json::to_vec(&payload).map_err(|e| CredenzaError::InternalError(e.to_string()))
    }

    /// The offboarding request (relay-host "Owners can export and leave"): this DID's signed
    /// revocation, with `assertion_key`, of the node delegation `grant_id` it onboarded with, at
    /// node time `now_ms`. The relay keeps the owner's data for the grace period, then deletes it.
    // @tg: implements:: [[openspec:relay-host#Owners can export and leave]] {note: "facade payload"}
    pub fn offboard_payload(
        &self,
        assertion_key: &CompositeKey,
        grant_id: &str,
        now_ms: i64,
    ) -> Result<Vec<u8>, CredenzaError> {
        signed_revocation_write(&self.did(), assertion_key, grant_id, now_ms)
    }
}
