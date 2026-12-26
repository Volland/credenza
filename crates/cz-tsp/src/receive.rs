//! Receiving: what a node (the owner's relay) does with an envelope, and how the owner's core
//! opens what the relay held (tsp-messaging "Owner-custody messages travel nested through the
//! relay", "sealedTo comes from the envelope", "Routes come from the owner's DID document").
//!
//! Order: bound and parse the envelope, check it is addressed to this node, check the suites,
//! resolve the sender, open the outer layer, then by payload: a node-custody message is opened;
//! a nested message sealed to a hosted owner is held opaque with an envelope-only receipt; a
//! routed message is forwarded to its next hop if this node forwards there. Stage-one policy
//! runs on the [`EnvelopeView`] before anything inner is opened.

use cz_model::{Custody, Stage, Time};
use cz_store::Cid;
use tsp_sdk::crypto::CryptoError;
use tsp_sdk::definitions::Payload;

use crate::envelope::{
    EnvelopeView, Limits, Probed, Refusal, RelationshipState, SenderCounters, check_suites, probe,
};
use crate::keys::{Party, Resolver, TspKeys};
use crate::rules;
use crate::seal::{Sealed, seal_payload};
use crate::stage_one::StageOne;

/// What the host knows about a sender beside the envelope: relationship state and counters.
pub trait EnvelopeContext {
    fn relationship(&self, sender: &str, receiver: &str) -> RelationshipState;
    fn counters(&self, sender: &str, at: Time) -> SenderCounters;
}

/// No relationship, no counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContext;

impl EnvelopeContext for NoContext {
    fn relationship(&self, _sender: &str, _receiver: &str) -> RelationshipState {
        RelationshipState::None
    }
    fn counters(&self, _sender: &str, _at: Time) -> SenderCounters {
        SenderCounters::default()
    }
}

/// A message opened for this host, with the custody its envelope gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The innermost sender VID.
    pub sender: String,
    /// The Credenza payload bytes (a message or a chunk).
    pub payload: Vec<u8>,
    pub view: EnvelopeView,
}

impl Opened {
    /// `sealedTo`, from the envelope only.
    pub fn sealed_to(&self) -> Custody {
        self.view.sealed_to
    }
}

/// The relay's receipt of a held owner-custody message: sender VID, inner receiver VID, size,
/// CID of the opaque inner bytes and node time, and nothing from the inner payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldReceipt {
    pub sender: String,
    pub inner_receiver: String,
    pub size: u64,
    pub inner_cid: Cid,
    pub at: Time,
}

/// An owner-custody message held for the owner's mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub receipt: HeldReceipt,
    /// The opaque inner TSP message, sealed to the owner.
    pub inner: Vec<u8>,
    pub view: EnvelopeView,
}

/// What a node did with an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Node custody: opened, for the owner's core (`sealedTo = node`).
    Open(Opened),
    /// Owner custody: held opaque (`sealedTo = owner`).
    Held(Held),
    /// Routed mode: forwarded to the next hop.
    Forward(Sealed),
    /// The inner receiver is not an owner this node hosts (a stale route).
    UnknownOwner { owner: String },
    /// A TSP padding or control message, discarded.
    Ignored,
}

/// A node's view of itself: its VID's keys, the owners it hosts, the relays it forwards to.
pub struct Node<'a> {
    pub party: &'a Party,
    pub hosted: &'a [String],
    pub forwards: &'a [String],
    pub resolver: &'a dyn Resolver,
    pub context: &'a dyn EnvelopeContext,
    pub limits: Limits,
}

fn malformed(p: &Probed, at: Time) -> Refusal {
    Refusal::envelope(rules::ENVELOPE_MALFORMED, Some(&p.sender), p.size, at)
}

fn resolve_sender(resolver: &dyn Resolver, p: &Probed, at: Time) -> Result<TspKeys, Refusal> {
    resolver
        .resolve(&p.sender, at, false)
        .map(|r| r.keys)
        .map_err(|_| {
            Refusal::at(
                Stage::Admission,
                rules::AUTHOR_UNRESOLVABLE,
                Some(&p.sender),
                p.size,
                at,
            )
        })
}

/// Opens `bytes` (already probed) as `receiver`; the payload as owned bytes.
fn open_layer(
    receiver: &Party,
    sender: &TspKeys,
    bytes: &[u8],
    p: &Probed,
    at: Time,
) -> Result<OpenedPayload, Refusal> {
    let mut buf = bytes.to_vec();
    let (payload, _, _) = tsp_sdk::crypto::open(receiver.owned(), &sender.to_sdk(), &mut buf)
        .map_err(|e| match e {
            // The envelope signature verified, yet the seal does not open with this VID's X-Wing
            // key: it was sealed under another suite (TSP has no KEM code point, so an X25519
            // seal of a long payload is only found here).
            CryptoError::CryptographicHpke(_) | CryptoError::CryptographicNacl(_) => {
                Refusal::envelope(rules::SEAL_SUITE, Some(&p.sender), p.size, at)
            }
            _ => malformed(p, at),
        })?;
    Ok(match payload {
        Payload::Content(c) => OpenedPayload::Content(c.to_vec()),
        Payload::NestedMessage(inner) => OpenedPayload::Nested(inner.to_vec()),
        Payload::RoutedMessage(hops, inner) => OpenedPayload::Routed(
            hops.iter()
                .map(|h| String::from_utf8_lossy(h).into_owned())
                .collect(),
            inner.to_vec(),
        ),
        _ => OpenedPayload::Other,
    })
}

enum OpenedPayload {
    Content(Vec<u8>),
    Nested(Vec<u8>),
    Routed(Vec<String>, Vec<u8>),
    Other,
}

impl Node<'_> {
    fn view(
        &self,
        sender: &str,
        receiver: &str,
        sealed_to: Custody,
        size: usize,
        at: Time,
    ) -> EnvelopeView {
        EnvelopeView {
            sender: sender.to_string(),
            receiver: receiver.to_string(),
            sealed_to,
            size: u64::try_from(size).unwrap_or(u64::MAX),
            at,
            relationship: self.context.relationship(sender, receiver),
            counters: self.context.counters(sender, at),
        }
    }

    fn stage_one(&self, policy: &dyn StageOne, view: &EnvelopeView) -> Result<(), Refusal> {
        policy.check(view).map_err(|(stage, rule)| Refusal {
            stage,
            rule,
            receipt: crate::envelope::RefusalReceipt {
                sender: Some(view.sender.clone()),
                size: view.size,
                at: view.at,
            },
        })
    }

    /// Receives one envelope at node time `at`.
    ///
    /// # Errors
    ///
    /// The refusal, at the envelope stage unless the sender is unresolvable.
    // @tg: implements:: [[openspec:tsp-messaging#sealedTo comes from the envelope]]
    // @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]] {note: "the relay opens only the outer layer"}
    // @tg: implements:: [[openspec:tsp-messaging#Stage-one policy sees only envelope fields]] {note: "stage one runs before the inner layer is opened"}
    pub fn receive(
        &self,
        bytes: &[u8],
        at: Time,
        policy: &dyn StageOne,
    ) -> Result<Received, Refusal> {
        let p = probe(bytes, &self.limits, at)?;
        if p.receiver.as_deref() != Some(self.party.vid()) {
            return Err(Refusal::envelope(
                rules::ROUTE_MISMATCH,
                Some(&p.sender),
                p.size,
                at,
            ));
        }
        check_suites(&p, Some(self.party), at)?;
        let sender = resolve_sender(self.resolver, &p, at)?;
        match open_layer(self.party, &sender, bytes, &p, at)? {
            OpenedPayload::Content(payload) => {
                let view = self.view(&p.sender, self.party.vid(), Custody::Node, p.size, at);
                self.stage_one(policy, &view)?;
                Ok(Received::Open(Opened {
                    sender: p.sender.clone(),
                    payload,
                    view,
                }))
            }
            OpenedPayload::Nested(inner) => self.nested(&p, inner, at, policy),
            OpenedPayload::Routed(hops, inner) => self.forward(&p, &hops, &inner, at),
            OpenedPayload::Other => Ok(Received::Ignored),
        }
    }

    /// The inner message of a nested envelope (or of a route's exit): sealed to this node, it is
    /// opened; sealed to a hosted owner, held; otherwise the owner is not hosted here.
    fn nested(
        &self,
        outer: &Probed,
        inner: Vec<u8>,
        at: Time,
        policy: &dyn StageOne,
    ) -> Result<Received, Refusal> {
        let q = probe(&inner, &self.limits, at).map_err(|_| malformed(outer, at))?;
        let Some(receiver) = q.receiver.clone() else {
            return Err(malformed(outer, at));
        };
        if receiver == self.party.vid() {
            check_suites(&q, Some(self.party), at).map_err(|r| Refusal {
                receipt: refused_outer(outer, at),
                ..r
            })?;
            let sender = resolve_sender(self.resolver, &q, at)?;
            return match open_layer(self.party, &sender, &inner, &q, at)? {
                OpenedPayload::Content(payload) => {
                    let view = self.view(&q.sender, &receiver, Custody::Node, outer.size, at);
                    self.stage_one(policy, &view)?;
                    Ok(Received::Open(Opened {
                        sender: q.sender.clone(),
                        payload,
                        view,
                    }))
                }
                _ => Err(malformed(outer, at)),
            };
        }
        if !self.hosted.contains(&receiver) {
            return Ok(Received::UnknownOwner { owner: receiver });
        }
        // The relay holds no owner key: only the suites the envelope shows are checked. A nested
        // relationship request or accept is signed only, by the protocol.
        if !crate::envelope::nested_relationship_control(&q, &inner) {
            check_suites(&q, None, at).map_err(|r| Refusal {
                receipt: refused_outer(outer, at),
                ..r
            })?;
        }
        let view = self.view(&q.sender, &receiver, Custody::Owner, outer.size, at);
        self.stage_one(policy, &view)?;
        Ok(Received::Held(Held {
            receipt: HeldReceipt {
                sender: q.sender.clone(),
                inner_receiver: receiver,
                size: u64::try_from(outer.size).unwrap_or(u64::MAX),
                inner_cid: Cid::of(&inner),
                at,
            },
            inner,
            view,
        }))
    }

    /// Routed mode: forward to the next hop if this node forwards there, nested when it is the
    /// route's last hop (the owner's node). Any other next hop is `route-mismatch`.
    // @tg: implements:: [[openspec:tsp-messaging#Routes come from the owner's DID document]] {note: "route-mismatch"}
    fn forward(
        &self,
        p: &Probed,
        hops: &[String],
        inner: &[u8],
        at: Time,
    ) -> Result<Received, Refusal> {
        let mismatch = || Refusal::envelope(rules::ROUTE_MISMATCH, Some(&p.sender), p.size, at);
        let Some((next, rest)) = hops.split_first() else {
            return Err(mismatch());
        };
        if !self.forwards.iter().any(|f| f == next) {
            return Err(mismatch());
        }
        let next_keys = self
            .resolver
            .resolve(next, at, false)
            .map_err(|_| mismatch())?
            .keys;
        let payload = if rest.is_empty() {
            Payload::NestedMessage(inner)
        } else {
            Payload::RoutedMessage(rest.iter().map(|h| h.as_bytes()).collect(), inner)
        };
        let bytes = seal_payload(self.party, &next_keys, payload).map_err(|_| mismatch())?;
        Ok(Received::Forward(Sealed {
            to: next_keys.vid.clone(),
            endpoint: next_keys.endpoint.clone(),
            bytes,
        }))
    }
}

/// A refusal of an inner layer records the outer envelope's sender and size.
fn refused_outer(outer: &Probed, at: Time) -> crate::envelope::RefusalReceipt {
    crate::envelope::RefusalReceipt {
        sender: Some(outer.sender.clone()),
        size: u64::try_from(outer.size).unwrap_or(u64::MAX),
        at,
    }
}

/// The owner's core opens a held inner message with the owner's X-Wing key (`sealedTo = owner`).
///
/// # Errors
///
/// The refusal: the envelope checks of [`Node::receive`] apply to the inner message.
// @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]] {note: "the owner opens the inner layer"}
pub fn open_held(
    owner: &Party,
    inner: &[u8],
    resolver: &dyn Resolver,
    context: &dyn EnvelopeContext,
    limits: &Limits,
    at: Time,
) -> Result<Opened, Refusal> {
    let q = probe(inner, limits, at)?;
    if q.receiver.as_deref() != Some(owner.vid()) {
        return Err(Refusal::envelope(
            rules::ROUTE_MISMATCH,
            Some(&q.sender),
            q.size,
            at,
        ));
    }
    check_suites(&q, Some(owner), at)?;
    let sender = resolve_sender(resolver, &q, at)?;
    match open_layer(owner, &sender, inner, &q, at)? {
        OpenedPayload::Content(payload) => Ok(Opened {
            sender: q.sender.clone(),
            payload,
            view: EnvelopeView {
                sender: q.sender.clone(),
                receiver: owner.vid().to_string(),
                sealed_to: Custody::Owner,
                size: u64::try_from(q.size).unwrap_or(u64::MAX),
                at,
                relationship: context.relationship(&q.sender, owner.vid()),
                counters: context.counters(&q.sender, at),
            },
        }),
        _ => Err(malformed(&q, at)),
    }
}
