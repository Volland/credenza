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

/// The thread id of a relationship request, which its accept names.
pub fn request_thread<D: AsRef<[u8]>>(m: &ReceivedTspMessage<D>) -> Option<Digest> {
    match m {
        ReceivedTspMessage::RequestRelationship { thread_id, .. } => Some(*thread_id),
        _ => None,
    }
}
