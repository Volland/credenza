//! Spike S2 (m0-hybrid-crypto design D5): can Credenza run `tsp_sdk` wherever its core runs, and
//! carry hybrid suites through it? The library half is what must build for wasm32, iOS and
//! Android; `main.rs` runs the round trips natively.

use tsp_sdk::definitions::{
    ReceivedRelationshipDelivery, ReceivedTspMessage, VidEncryptionKeyType, VidSignatureKeyType,
};
use tsp_sdk::{OwnedVid, SecureStore as Store, VerifiedVid};

/// Result of a round trip: the message as opened by the receiver, and the suites the envelope
/// used.
#[derive(Debug)]
pub struct Delivered {
    pub message: Vec<u8>,
    pub crypto: String,
    pub signature: String,
}

fn party(sig: VidSignatureKeyType, enc: VidEncryptionKeyType) -> OwnedVid {
    let url = url::Url::parse("tcp://127.0.0.1:1").expect("static URL");
    OwnedVid::new_did_peer_with_key_types(url, sig, enc)
}

fn err(e: impl core::fmt::Debug) -> String {
    format!("{e:?}")
}

/// Two stores, a relationship handshake, then one message from alice to bob.
fn related(
    sig: VidSignatureKeyType,
    enc: VidEncryptionKeyType,
) -> Result<(Store, Store, String, String), String> {
    let (a, b) = (Store::new(), Store::new());
    let (alice, bob) = (party(sig, enc), party(sig, enc));
    let (alice_id, bob_id) = (alice.identifier().to_string(), bob.identifier().to_string());
    a.add_private_vid(alice.clone(), None).map_err(err)?;
    b.add_private_vid(bob.clone(), None).map_err(err)?;
    a.add_verified_vid(bob, None).map_err(err)?;
    b.add_verified_vid(alice, None).map_err(err)?;

    let (_, mut request) = a
        .make_relationship_request(&alice_id, &bob_id, None)
        .map_err(err)?;
    let thread_id = match b.open_message(&mut request).map_err(err)? {
        ReceivedTspMessage::RequestRelationship { thread_id, .. } => thread_id,
        other => return Err(format!("expected a request, got {other:?}")),
    };
    let (_, mut accept) = b
        .make_relationship_accept(&bob_id, &alice_id, thread_id, None)
        .map_err(err)?;
    match a.open_message(&mut accept).map_err(err)? {
        ReceivedTspMessage::AcceptRelationship { .. } => {}
        other => return Err(format!("expected an accept, got {other:?}")),
    }
    Ok((a, b, alice_id, bob_id))
}

fn deliver(from: &Store, to: &Store, s: &str, r: &str, msg: &[u8]) -> Result<Delivered, String> {
    let (_, mut sealed) = from.seal_message(s, r, msg).map_err(err)?;
    match to.open_message(&mut sealed).map_err(err)? {
        ReceivedTspMessage::GenericMessage {
            sender,
            message,
            message_type,
            ..
        } if sender == s => Ok(Delivered {
            message: message.to_vec(),
            crypto: format!("{:?}", message_type.crypto_type),
            signature: format!("{:?}", message_type.signature_type),
        }),
        other => Err(format!("expected a message from {s}, got {other:?}")),
    }
}

/// Direct mode: a relationship between two VIDs and one sealed message.
pub fn direct(
    sig: VidSignatureKeyType,
    enc: VidEncryptionKeyType,
    msg: &[u8],
) -> Result<Delivered, String> {
    let (a, b, alice, bob) = related(sig, enc)?;
    deliver(&a, &b, &alice, &bob, msg)
}

/// Nested mode: a nested relationship inside the direct one (fresh inner VIDs on both sides),
/// then one message between the inner VIDs, carried inside an outer envelope.
pub fn nested(
    sig: VidSignatureKeyType,
    enc: VidEncryptionKeyType,
    msg: &[u8],
) -> Result<Delivered, String> {
    let (a, b, alice, bob) = related(sig, enc)?;
    let ((_, mut request), alice_inner) = a
        .make_nested_relationship_request(&alice, &bob)
        .map_err(err)?;
    let (thread_id, alice_inner_id) = match b.open_message(&mut request).map_err(err)? {
        ReceivedTspMessage::RequestRelationship {
            thread_id,
            delivery: ReceivedRelationshipDelivery::Nested { nested_vid },
            ..
        } => (thread_id, nested_vid),
        other => return Err(format!("expected a nested request, got {other:?}")),
    };
    if alice_inner_id != alice_inner.identifier() {
        return Err("nested request names another inner VID".into());
    }
    let ((_, mut accept), bob_inner) = b
        .make_nested_relationship_accept(&bob, &alice_inner_id, thread_id)
        .map_err(err)?;
    match a.open_message(&mut accept).map_err(err)? {
        ReceivedTspMessage::AcceptRelationship { .. } => {}
        other => return Err(format!("expected a nested accept, got {other:?}")),
    }
    deliver(
        &a,
        &b,
        alice_inner.identifier(),
        bob_inner.identifier(),
        msg,
    )
}

/// UniFFI objects are `Arc<T>` with `T: Send + Sync`; the store qualifies, so the `credenza`
/// facade can hold one per endpoint (adr:0021). Received messages borrow the caller's buffer and
/// are copied into owned records at the boundary.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<Store>();
    send_sync::<OwnedVid>();
};
