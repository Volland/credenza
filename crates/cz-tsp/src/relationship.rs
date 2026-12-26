//! TSP relationship control messages of one party (m2-relay-relationships design D9): sealing a
//! request or an accept and opening what peers send, with that party's own keys only. A relay
//! forms a peer's relationship with its node VID this way, never with an owner key.
//!
//! An [`Endpoint`] is a `tsp_sdk` store holding the party and the peers it knows. The relay makes
//! a fresh one for each request: the relationship state lives in the owner's book
//! (`cz-relationship`), not in an SDK wallet. A peer keeps one, so it can match the accept to
//! the request it sent.

use tsp_sdk::SecureStore;
use tsp_sdk::definitions::{Digest, ReceivedTspMessage, VerifiedVid as _};

use crate::keys::{Party, TspKeys};
use crate::seal::SealError;

fn sdk(e: impl std::fmt::Display) -> SealError {
    SealError::Sdk(e.to_string())
}

/// One party's view of its relationships, for sealing and opening control messages.
pub struct Endpoint {
    me: String,
    store: SecureStore,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("me", &self.me)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint of `me`, knowing no peer yet.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses the party's keys.
    pub fn new(me: &Party) -> Result<Endpoint, SealError> {
        let store = SecureStore::new();
        store
            .add_private_vid(me.owned().clone(), None)
            .map_err(sdk)?;
        Ok(Endpoint {
            me: me.vid().to_string(),
            store,
        })
    }

    /// Learns `peer`'s keys (resolved by the caller at node time). Credenza seals only to
    /// post-quantum keys.
    ///
    /// # Errors
    ///
    /// [`SealError::Classical`] for keys that are not post-quantum, or [`SealError::Sdk`].
    pub fn know(&self, peer: &TspKeys) -> Result<(), SealError> {
        if !peer.post_quantum() {
            return Err(SealError::Classical(peer.vid.clone()));
        }
        self.store
            .add_verified_vid(peer.to_sdk(), None)
            .map_err(sdk)
    }

    /// Opens `bytes`, a TSP message to this endpoint from a peer it knows, and hands the opened
    /// message to `read` (for `cz_relationship::tsp::control_of`).
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] for an envelope that does not open or verify, or from an unknown peer.
    pub fn open<T>(
        &self,
        bytes: &[u8],
        read: impl FnOnce(&ReceivedTspMessage<&[u8]>) -> T,
    ) -> Result<T, SealError> {
        let mut buf = bytes.to_vec();
        let m = self.store.open_message(&mut buf).map_err(sdk)?;
        Ok(read(&m))
    }

    /// Whether `named`, the sender an opened message names, is `peer`: its VID, or the VID TSP
    /// introduced it by. A relationship request introduces a `did:peer` sender in its
    /// `did:peer:4` long form and names it by the short form; what binds the two is that the
    /// introduced VID carries `peer`'s signing and sealing keys.
    pub fn is_peer(&self, named: &str, peer: &TspKeys) -> bool {
        if named == peer.vid {
            return true;
        }
        let Ok(v) = self.store.get_verified_vid(named) else {
            return false;
        };
        let w = peer.to_sdk();
        v.verifying_key().as_ref() == w.verifying_key().as_ref()
            && v.encryption_key().as_ref() == w.encryption_key().as_ref()
    }

    /// Restores the direct relationship with the known peer `peer` whose request had thread
    /// `thread_id`, so a cancel naming that thread opens (TSP spec 7.3). A relay rebuilds its
    /// endpoint for each message; the relationship itself is kept in the owner's book.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] for an unknown peer.
    pub fn relate(&self, peer: &str, thread_id: Digest) -> Result<(), SealError> {
        self.store
            .set_relation_and_status_for_vid(
                peer,
                tsp_sdk::RelationshipStatus::Bidirectional {
                    invite_digest: thread_id,
                    reply_digest: thread_id,
                    outstanding_nested_requests: Vec::new(),
                },
                &self.me,
            )
            .map_err(sdk)
    }

    /// Restores this endpoint's outstanding request to the known peer `peer`, of thread
    /// `thread_id`, so the peer's accept of it opens (TSP spec 7.2).
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] for an unknown peer.
    pub fn relate_requested(&self, peer: &str, thread_id: Digest) -> Result<(), SealError> {
        self.store
            .set_relation_and_status_for_vid(
                peer,
                tsp_sdk::RelationshipStatus::Unidirectional {
                    invite_digest: thread_id,
                },
                &self.me,
            )
            .map_err(sdk)
    }

    /// Seals a direct relationship request to the known peer `peer`, and returns it with its
    /// thread id, which the peer's accept and either side's cancel name.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    pub fn request_with_thread(&self, peer: &str) -> Result<(Vec<u8>, Digest), SealError> {
        let bytes = self.request(peer)?;
        match self
            .store
            .relation_status_for_vid_pair(&self.me, peer)
            .map_err(sdk)?
        {
            tsp_sdk::RelationshipStatus::Unidirectional { invite_digest } => {
                Ok((bytes, invite_digest))
            }
            _ => Err(SealError::Sdk(
                "the request left no outstanding thread".into(),
            )),
        }
    }

    /// Seals the cancel of this endpoint's direct relationship with `peer`.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when there is no relationship to cancel.
    pub fn cancel(&self, peer: &str) -> Result<Vec<u8>, SealError> {
        let (_, bytes) = self
            .store
            .make_relationship_cancel(&self.me, peer)
            .map_err(sdk)?;
        Ok(bytes)
    }

    /// Seals a direct relationship request to the known peer `peer`.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    pub fn request(&self, peer: &str) -> Result<Vec<u8>, SealError> {
        let (_, bytes) = self
            .store
            .make_relationship_request(&self.me, peer, None)
            .map_err(sdk)?;
        Ok(bytes)
    }

    /// Seals the accept of the direct relationship request `thread_id` from the known peer
    /// `peer`: a TSP message signed and sealed with this endpoint's keys alone.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    // @tg: implements:: [[openspec:relay-host#Node acceptance forms a node-VID relationship]] {note: "the accept, with the node's keys"}
    pub fn accept(&self, peer: &str, thread_id: Digest) -> Result<Vec<u8>, SealError> {
        let (_, bytes) = self
            .store
            .make_relationship_accept(&self.me, peer, thread_id, None)
            .map_err(sdk)?;
        Ok(bytes)
    }
}

impl Endpoint {
    /// The signed inner message of a nested relationship request from this endpoint's party to
    /// the known peer `peer`, for an outer relationship another party holds (a relay node wraps
    /// it with [`nest`]). Returns the inner message and its thread id; the caller keeps the
    /// request (in the owner's relationship book).
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    pub fn detached_nested_request(&self, peer: &str) -> Result<(Vec<u8>, Digest), SealError> {
        self.store
            .make_detached_nested_relationship_request(&self.me, peer)
            .map_err(sdk)
    }

    /// Opens `inner`, the inner message of a nested relationship accept that `outer_sender` sent
    /// `outer_receiver` (the relay node, which held it for the owner), answering this endpoint's
    /// request `thread_id`. Returns the peer's nested VID; the nested relationship is recorded, so
    /// the peer's messages in it open.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] for an inner message that does not verify or answers another request.
    pub fn open_detached_nested_accept(
        &self,
        outer_sender: &str,
        outer_receiver: &str,
        inner: &[u8],
        thread_id: Digest,
    ) -> Result<String, SealError> {
        let mut buf = inner.to_vec();
        let (peer, _) = self
            .store
            .open_detached_nested_relationship_accept(
                outer_sender,
                outer_receiver,
                &mut buf,
                thread_id,
                &self.me,
            )
            .map_err(sdk)?;
        Ok(peer)
    }

    /// Accepts the nested relationship request `thread_id` from `nested_peer`, nested in this
    /// endpoint's relationship with that VID's parent: the outer message and this side's new
    /// nested VID (what a peer's wallet does).
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    pub fn nested_accept(
        &self,
        nested_peer: &str,
        thread_id: Digest,
    ) -> Result<(Vec<u8>, String), SealError> {
        let ((_, bytes), vid) = self
            .store
            .make_nested_relationship_accept(&self.me, nested_peer, thread_id)
            .map_err(sdk)?;
        Ok((bytes, vid.identifier().to_string()))
    }

    /// Seals `content` from `sender` (this endpoint's party or a nested VID it made) to `receiver`,
    /// nested in the outer relationship when the two are nested VIDs.
    ///
    /// # Errors
    ///
    /// [`SealError::Sdk`] when the SDK refuses.
    pub fn seal(&self, sender: &str, receiver: &str, content: &[u8]) -> Result<Vec<u8>, SealError> {
        let (_, bytes) = self
            .store
            .seal_message(sender, receiver, content)
            .map_err(sdk)?;
        Ok(bytes)
    }
}

/// Seals `inner` in an outer message from `sender` to `receiver` (TSP nested mode): how a relay
/// node carries the owner's nested relationship request over the peer's relationship with the
/// node VID, without opening or holding anything of the owner's.
///
/// # Errors
///
/// [`SealError`] when a key is not post-quantum or the SDK refuses.
pub fn nest(sender: &Party, receiver: &TspKeys, inner: &[u8]) -> Result<Vec<u8>, SealError> {
    if !receiver.post_quantum() {
        return Err(SealError::Classical(receiver.vid.clone()));
    }
    crate::seal::seal_payload(
        sender,
        receiver,
        tsp_sdk::definitions::Payload::NestedMessage(inner),
    )
}

/// The thread id of a relationship request, which its accept names.
pub fn request_thread<D: AsRef<[u8]>>(m: &ReceivedTspMessage<D>) -> Option<Digest> {
    match m {
        ReceivedTspMessage::RequestRelationship { thread_id, .. } => Some(*thread_id),
        _ => None,
    }
}
