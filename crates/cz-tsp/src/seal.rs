//! Sending: sealing by custody (tsp-messaging "Sealing follows custody", "Owner-custody messages
//! travel nested through the relay") and routing through the owner's `CredenzaTSPRoute`
//! intermediaries ("Routes come from the owner's DID document").
//!
//! A route `[i1, …, ik]` ends at the owner's node `ik`. The message proper is sealed to the node
//! for node custody and end-to-end to the owner for owner custody. With a one-hop route it goes
//! to the node directly (node custody) or nested in an outer message to the node (owner
//! custody); with a longer route, in routed mode to `i1` with the hop list `[i2, …, ik]`, and the
//! last intermediary hands it to the node nested, as `tsp_sdk` forwards a route's exit.

use cz_model::{Custody, Time};
use tsp_sdk::definitions::Payload;
use url::Url;

use crate::keys::{Party, ResolveFailure, Resolver, TspKeys};

/// A sealed envelope and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The VID of the first hop (the node, or the first intermediary of a route).
    pub to: String,
    /// The first hop's TSP endpoint.
    pub endpoint: Url,
    /// The CESR bytes.
    pub bytes: Vec<u8>,
}

/// Why sealing failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The SDK refused to seal (bad keys).
    #[error("tsp_sdk: {0}")]
    Sdk(String),
    /// A recipient's keys are not post-quantum: Credenza seals only with X-Wing and signs only
    /// with ML-DSA-65.
    #[error("{0} publishes no post-quantum TSP keys")]
    Classical(String),
    /// The owner's DID document lists no `CredenzaTSPRoute`.
    #[error("{0} publishes no route")]
    NoRoute(String),
    /// A VID on the way could not be resolved.
    #[error("unresolvable: {0}")]
    Unresolvable(#[from] ResolveFailure),
}

fn sdk(e: impl std::fmt::Display) -> SealError {
    SealError::Sdk(e.to_string())
}

/// One TSP message from `sender` to `receiver` carrying `payload`.
pub(crate) fn seal_payload(
    sender: &Party,
    receiver: &TspKeys,
    payload: Payload<'_, &[u8]>,
) -> Result<Vec<u8>, SealError> {
    tsp_sdk::crypto::seal(sender.owned(), &receiver.to_sdk(), payload).map_err(sdk)
}

/// One TSP message from `sender` to `receiver` with whatever suites their keys carry, without
/// Credenza's post-quantum check: for building the refusal fixtures of `seal-suite` and
/// `signature-suite`, and for peers that are not Credenza parties. Credenza senders use
/// [`seal_for`] or [`seal_to_owner`].
///
/// # Errors
///
/// [`SealError::Sdk`] when the SDK refuses.
pub fn seal_raw(sender: &Party, receiver: &TspKeys, payload: &[u8]) -> Result<Vec<u8>, SealError> {
    seal_payload(sender, receiver, Payload::Content(payload))
}

fn pq(keys: &TspKeys) -> Result<(), SealError> {
    if keys.post_quantum() {
        Ok(())
    } else {
        Err(SealError::Classical(keys.vid.clone()))
    }
}

/// Seals `payload` by custody for an owner whose node is `node`: node custody to the node VID
/// directly, owner custody end-to-end to the owner VID, nested inside an outer message to the
/// node (TSP nested mode). The envelope is signed with the sender's ML-DSA-65 key and sealed
/// with X-Wing (`tsp_sdk`'s post-quantum suite, adr:0022).
///
/// # Errors
///
/// [`SealError`] when a key is not post-quantum or the SDK refuses.
// @tg: implements:: [[openspec:tsp-messaging#Sealing follows custody]]
// @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]]
pub fn seal_for(
    custody: Custody,
    sender: &Party,
    owner: &TspKeys,
    node: &TspKeys,
    payload: &[u8],
) -> Result<Sealed, SealError> {
    pq(node)?;
    let bytes = match custody {
        Custody::Node => seal_payload(sender, node, Payload::Content(payload))?,
        Custody::Owner => {
            pq(owner)?;
            let inner = seal_payload(sender, owner, Payload::Content(payload))?;
            seal_payload(sender, node, Payload::NestedMessage(inner.as_slice()))?
        }
    };
    Ok(Sealed {
        to: node.vid.clone(),
        endpoint: node.endpoint.clone(),
        bytes,
    })
}

/// Seals `payload` for `owner` along the owner's published route at node time `at`: resolve the
/// owner, take its `CredenzaTSPRoute` intermediaries in order, seal by custody, and send in routed
/// mode when the route has more than one hop.
///
/// # Errors
///
/// [`SealError::NoRoute`] when the owner publishes none, [`SealError::Unresolvable`] when the owner
/// or a hop cannot be resolved.
// @tg: implements:: [[openspec:tsp-messaging#Routes come from the owner's DID document]]
pub fn seal_to_owner(
    custody: Custody,
    sender: &Party,
    owner: &str,
    resolver: &dyn Resolver,
    at: Time,
    refresh: bool,
    payload: &[u8],
) -> Result<Sealed, SealError> {
    let resolved = resolver.resolve(owner, at, refresh)?;
    let mut hops = Vec::with_capacity(resolved.route.len());
    for vid in &resolved.route {
        hops.push(resolver.resolve(vid, at, refresh)?.keys);
    }
    let (node, intermediaries) = match hops.split_last() {
        Some((node, rest)) => (node, rest),
        None => return Err(SealError::NoRoute(owner.to_string())),
    };
    let Some((first, rest)) = intermediaries.split_first() else {
        return seal_for(custody, sender, &resolved.keys, node, payload);
    };
    pq(first)?;
    pq(node)?;
    let inner = match custody {
        Custody::Node => seal_payload(sender, node, Payload::Content(payload))?,
        Custody::Owner => {
            pq(&resolved.keys)?;
            seal_payload(sender, &resolved.keys, Payload::Content(payload))?
        }
    };
    let hop_list: Vec<&[u8]> = rest
        .iter()
        .chain(std::iter::once(node))
        .map(|k| k.vid.as_bytes())
        .collect();
    let bytes = seal_payload(
        sender,
        first,
        Payload::RoutedMessage(hop_list, inner.as_slice()),
    )?;
    Ok(Sealed {
        to: first.vid.clone(),
        endpoint: first.endpoint.clone(),
        bytes,
    })
}

/// What a sender's delivery attempt learned from the first hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Accepted for forwarding or holding.
    Accepted,
    /// The relay no longer hosts the owner (relay-host answers as for an unknown owner).
    UnknownOwner,
}

/// Sends to an owner along its route, and once more along a freshly resolved route when the
/// first relay answers that it no longer hosts the owner (a stale route). `deliver` carries the
/// envelope to its first hop.
///
/// # Errors
///
/// As [`seal_to_owner`].
pub fn send_to_owner(
    custody: Custody,
    sender: &Party,
    owner: &str,
    resolver: &dyn Resolver,
    at: Time,
    payload: &[u8],
    mut deliver: impl FnMut(&Sealed) -> Delivery,
) -> Result<(Sealed, Delivery), SealError> {
    let first = seal_to_owner(custody, sender, owner, resolver, at, false, payload)?;
    match deliver(&first) {
        Delivery::Accepted => Ok((first, Delivery::Accepted)),
        Delivery::UnknownOwner => {
            let again = seal_to_owner(custody, sender, owner, resolver, at, true, payload)?;
            let d = deliver(&again);
            Ok((again, d))
        }
    }
}
