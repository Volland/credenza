//! Node acceptance (relay-host "Node acceptance forms a node-VID relationship", design D9).
//!
//! A peer asks for a relationship by sending the node VID a TSP relationship request for one of
//! the owners it hosts (the receiver, found through the routing table). The relay opens it with
//! the node's keys and steps the owner's relationship book as host `node` under the owner's
//! compiled policy: `nodeMayAccept` counts only while the node delegation grant covers
//! `process` on `credenza:relationships`. The receipt is recorded in the owner file. When the
//! step accepts, the relay seals the TSP accept from the node VID to the peer, with the node's
//! keys alone: the relationship is between the peer and the node VID, and no owner key is used.
//!
//! The accepted peer then feeds `decide` as related (`serve::base_of`), so its node-custody
//! writes are admitted. Owner-custody messages need the owner's own relationship, which the
//! owner's core nests over the node relationship when it is next online.

use cz_model::relationship::{Actor, Mode, RState, Receipt, Result as StepResult};
use cz_relationship::machine::{new_book, step};
use cz_relationship::store::{load, record};
use cz_relationship::tsp::{Control, Effect, control_of, effects, event};
use cz_store::NodeTime;
use cz_tsp::keys::TspKeys;

use crate::keystore::NodeKeystore;
use crate::serve::base_of;
use crate::tenants::FixedNow;
use crate::{Relay, RelayError};

/// A relationship request received by the node VID.
#[derive(Debug, Clone, Copy)]
pub struct RelationshipRequest<'a> {
    /// The VID the request is for: an owner, or another VID the routing table maps to one.
    pub receiver: &'a str,
    /// The requesting peer's TSP keys, resolved at node time.
    pub peer: &'a TspKeys,
    /// The request: a TSP message from the peer to the node VID.
    pub envelope: &'a [u8],
    /// Whether the request's presentation satisfied the policy predicate, checked by the caller;
    /// `None` when it carries none.
    pub vp_ok: Option<bool>,
}

/// What the node did with a relationship request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeAcceptance {
    /// The peer is `accepted` in the owner's book; `accept` is the TSP accept to send it, from
    /// the node VID.
    Accepted { receipt: Receipt, accept: Vec<u8> },
    /// Recorded without accepting: `pending` for the owner's approval (`notify_owner`), or
    /// ignored with a named rule.
    Recorded {
        receipt: Receipt,
        notify_owner: bool,
    },
    /// Not a direct relationship request from that peer to the node VID: nothing recorded.
    NotARequest,
}

/// The relationship machine's mode of the compiled policy's.
fn book_mode(m: &cz_policy::compile::Mode) -> Mode {
    match m {
        cz_policy::compile::Mode::Auto => Mode::Auto,
        cz_policy::compile::Mode::VpGated { predicate } => Mode::VpGated {
            pred: predicate.clone(),
        },
        cz_policy::compile::Mode::OwnerApproved => Mode::OwnerApproved,
    }
}

fn keys_error(e: cz_tsp::seal::SealError) -> RelayError {
    RelayError::Keys(e.to_string())
}

impl Relay {
    /// Handles `req` at node time `now` with the node's keys `keys`.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when no hosted owner serves the receiver, keys that are not this node's, or
    /// a store, policy or sealing failure.
    // @tg: implements:: [[openspec:relay-host#Node acceptance forms a node-VID relationship]] {note: "relay"}
    pub fn relationship_request(
        &self,
        req: &RelationshipRequest<'_>,
        keys: &NodeKeystore,
        now: NodeTime,
    ) -> Result<NodeAcceptance, RelayError> {
        self.check_keys(keys)?;
        // a request names no thread of an earlier relationship, so the book is not consulted
        let none = new_book("", Mode::OwnerApproved, false, 0);
        let node = cz_tsp::relationship::Endpoint::new(keys.party()).map_err(keys_error)?;
        let opened = node.know(req.peer).and_then(|()| {
            node.open(req.envelope, |m| {
                (
                    control_of(m, &none, |_| None),
                    cz_tsp::relationship::request_thread(m),
                )
            })
        });
        let Ok((Some(Control::Request { peer, outer: None }), Some(thread))) = opened else {
            return Ok(NodeAcceptance::NotARequest);
        };
        // TSP may name the peer by the VID it introduced it with; the book names it by its own
        if !node.is_peer(&peer, req.peer) {
            return Ok(NodeAcceptance::NotARequest);
        }
        let peer = req.peer.vid.clone();
        let tenant = self.for_receiver(req.receiver)?;
        let node_vid = self.node_vid.clone();
        let (receipt, fx) = tenant.write(&FixedNow(now.0), |store, at| {
            let t = u64::try_from(at.0).unwrap_or(0);
            let base = base_of(store)?;
            let settings = cz_core::PolicyInputs::at(store, &base, at)?
                .compiled()
                .settings
                .clone();
            let grants = cz_grants::GrantInputs::load(store, &base)?;
            let delegated = cz_grants::node_may_process(
                &grants.state(store.vid()),
                &node_vid,
                cz_protocol::RELATIONSHIPS_HASH,
                &[],
                t,
            );
            let book = load(
                store,
                store.vid(),
                book_mode(&settings.mode),
                settings.node_may_accept && delegated,
                settings.cooldown,
            )?;
            let e = event(Control::Request { peer, outer: None }, true, req.vp_ok);
            let (after, r) = step(&book, Actor::Node, t, &e);
            record(store, Actor::Node, &e, &book, &after, &r)?;
            Ok::<_, RelayError>((r.clone(), effects(&book, &e, &r)))
        })?;
        if matches!(
            receipt.result,
            StepResult::Applied {
                s: RState::Accepted
            }
        ) && fx.iter().any(|f| matches!(f, Effect::SendAccept { .. }))
        {
            // to the peer's own VID, which its wallet holds the keys of
            let accept = node.accept(&req.peer.vid, thread).map_err(keys_error)?;
            return Ok(NodeAcceptance::Accepted { receipt, accept });
        }
        let notify_owner = fx.iter().any(|f| matches!(f, Effect::NotifyOwner { .. }));
        Ok(NodeAcceptance::Recorded {
            receipt,
            notify_owner,
        })
    }
}
