//! TSP relationship control messages as machine events, and the outbound effects of a step (design
//! "Rust shape", module `tsp`).
//!
//! A message `tsp_sdk` opened is authenticated: its envelope signature verified against the
//! sender's key resolved at node time, so its event carries `auth_ok = true`. A host that probes an
//! envelope whose signature fails passes the claimed sender's control with `auth_ok = false`, and
//! the machine ignores it (`relationship-unauthenticated`).
//!
//! Outbound messages are derived from `applied` receipts only, never from the event alone, so a
//! retransmitted request (ignored as `relationship-duplicate`) never sends a second accept.

use alloc::vec::Vec;

use tsp_sdk::definitions::{
    Digest, ReceivedRelationshipDelivery, ReceivedRelationshipForm, ReceivedTspMessage,
};

use crate::machine::{Book, Event, Receipt, StepResult, entry_of, live, state_of};
use cz_model::Vid;
use cz_model::relationship::RState;

/// A relationship control message, before authentication is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// A request from `peer`; nested under `outer` when it travelled inside the outer
    /// relationship (TSP nested mode, `peer` the pairwise VID).
    Request {
        peer: Vid,
        outer: Option<Vid>,
    },
    Accept {
        peer: Vid,
    },
    Cancel {
        peer: Vid,
    },
}

/// The control message of an opened TSP message, or `None` for any other message and for a
/// parallel relationship form (not a relationship event in M2).
///
/// A cancel names the relationship by thread digest; `thread_peer` maps a digest to the peer whose
/// relationship it formed. The cancel moves that peer only when it is the sender or a pairwise VID
/// nested under the sender in `book`; otherwise it is the sender's own cancel, so a control
/// message from `x` never moves another peer's relationship.
pub fn control_of<D: AsRef<[u8]>>(
    msg: &ReceivedTspMessage<D>,
    book: &Book,
    thread_peer: impl Fn(&Digest) -> Option<Vid>,
) -> Option<Control> {
    match msg {
        ReceivedTspMessage::RequestRelationship {
            sender,
            form,
            delivery,
            ..
        } => {
            if !matches!(form, ReceivedRelationshipForm::Direct) {
                return None;
            }
            Some(match delivery {
                ReceivedRelationshipDelivery::Nested { nested_vid } => Control::Request {
                    peer: nested_vid.clone(),
                    outer: Some(sender.clone()),
                },
                ReceivedRelationshipDelivery::Direct | ReceivedRelationshipDelivery::Routed => {
                    Control::Request {
                        peer: sender.clone(),
                        outer: None,
                    }
                }
            })
        }
        ReceivedTspMessage::AcceptRelationship {
            sender,
            form,
            delivery,
            ..
        } => {
            if !matches!(form, ReceivedRelationshipForm::Direct) {
                return None;
            }
            Some(Control::Accept {
                peer: match delivery {
                    ReceivedRelationshipDelivery::Nested { nested_vid } => nested_vid.clone(),
                    _ => sender.clone(),
                },
            })
        }
        ReceivedTspMessage::CancelRelationship {
            sender, thread_id, ..
        } => {
            let peer = thread_peer(thread_id)
                .filter(|w| w == sender || entry_of(book, w).outer.as_deref() == Some(sender))
                .unwrap_or_else(|| sender.clone());
            Some(Control::Cancel { peer })
        }
        _ => None,
    }
}

/// The machine event of a control message: `auth_ok` from the envelope check, `vp_ok` from the
/// request's presentation (verified at ingest, predicate evaluated by the protocol predicate
/// engine; `None` when the request carries none).
pub fn event(c: Control, auth_ok: bool, vp_ok: Option<bool>) -> Event {
    match c {
        Control::Request { peer, outer } => Event::RecvRequest {
            peer,
            auth_ok,
            vp_ok,
            outer,
        },
        Control::Accept { peer } => Event::RecvAccept { peer, auth_ok },
        Control::Cancel { peer } => Event::RecvCancel { peer, auth_ok },
    }
}

/// What a step asks the host to send or show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Send a relationship request to `peer`.
    SendRequest { peer: Vid },
    /// Send an accept to `peer` (inside the relationship with `outer` for a nested one).
    SendAccept { peer: Vid, outer: Option<Vid> },
    /// Send a relationship cancel to `peer`.
    SendCancel { peer: Vid },
    /// Tell the owner's devices that `peer` waits for approval (through the mailbox).
    NotifyOwner { peer: Vid },
}

/// The effects of the step that took `before` through `e` to receipt `r`: none unless `r` is
/// `applied`. An inbound request that ended `pending` notifies the owner; a refused `vpGated`
/// request is ignored, so it notifies no one (D14).
pub fn effects(before: &Book, e: &Event, r: &Receipt) -> Vec<Effect> {
    let StepResult::Applied { s } = r.result else {
        return Vec::new();
    };
    let was_live = |p: &str| live(state_of(before, p));
    let one = match e {
        Event::Request { peer } => Some(Effect::SendRequest { peer: peer.clone() }),
        Event::RecvRequest { peer, outer, .. } => match s {
            RState::Accepted => Some(Effect::SendAccept {
                peer: peer.clone(),
                outer: outer.clone(),
            }),
            RState::Pending => Some(Effect::NotifyOwner { peer: peer.clone() }),
            _ => None,
        },
        Event::Approve { peer, .. } => Some(Effect::SendAccept {
            peer: peer.clone(),
            outer: None,
        }),
        Event::Cancel { peer } | Event::Block { peer } if was_live(peer) => {
            Some(Effect::SendCancel { peer: peer.clone() })
        }
        _ => None,
    };
    one.into_iter().collect()
}
