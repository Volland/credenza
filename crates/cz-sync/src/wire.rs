//! Change sets and pull requests as TSP payloads (design D1 "Transport"; spec "Change sets travel
//! only between owner and node VIDs over TSP").
//!
//! A change set is the JCS form of `{"type":"credenza/sync/changeset/v1","since":S,"upto":U,
//! "bundle":B}`: `B` is the composite-signed `tiramemsu-signed-bundle/2` as text, verified by the
//! tiramemsu contract and never by a flag on the wire. A pull request is `{"type":
//! "credenza/sync/pull/v1","since":S}`. Both name no actor: the actor is the TSP sender the
//! envelope authenticated, so no other transport carries them. Decoding is strict: unknown or
//! missing keys, nulls and any byte form other than the canonical one are `payload-malformed`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use cz_model::Time;
use cz_model::sync::Side;
use serde::{Deserialize, Serialize};

use crate::import::{SyncRefusal, gate_open};

/// The payload type of a change set.
pub const CHANGESET_TYPE: &str = "credenza/sync/changeset/v1";
/// The payload type of a request to send again from a cursor.
pub const PULL_TYPE: &str = "credenza/sync/pull/v1";
/// The payload type of one blob (`m3-sync-blobs`).
pub const BLOB_TYPE: &str = "credenza/sync/blob/v1";
/// The rule of a payload that is not exactly the wire form.
pub const PAYLOAD_MALFORMED: &str = "payload-malformed";

/// A change set on the wire: its range and the signed bundle, still to be verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireChangeSet {
    pub bundle: String,
    pub since: Time,
    #[serde(rename = "type")]
    kind: String,
    pub upto: Time,
}

/// A request to send the change set after `since` again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePull {
    pub since: Time,
    #[serde(rename = "type")]
    kind: String,
    /// The CIDs of the blobs the asker lacks.
    #[serde(rename = "wantBlobs")]
    pub want_blobs: Vec<String>,
}

/// One blob on the wire: its CID, its stored ciphertext and its content key, both in lower hex.
/// The CID is the associated data of the ciphertext, so it is checked after decryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireBlob {
    pub cid: String,
    pub ciphertext: String,
    pub key: String,
    #[serde(rename = "type")]
    kind: String,
}

/// What a payload is, by its `type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    ChangeSet,
    Pull,
    Blob,
}

#[derive(Deserialize)]
struct Typed {
    #[serde(rename = "type")]
    kind: Option<String>,
}

fn jcs<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    let value = serde_json::to_value(v).ok()?;
    cz_crypto::jcs::canonicalize_value(&value).ok()
}

/// Whether `payload` claims to be a sync payload (its `type`), whatever else it holds.
#[must_use]
pub fn kind_of(payload: &[u8]) -> Option<PayloadKind> {
    let k = serde_json::from_slice::<Typed>(payload).ok()?.kind?;
    match k.as_str() {
        CHANGESET_TYPE => Some(PayloadKind::ChangeSet),
        PULL_TYPE => Some(PayloadKind::Pull),
        BLOB_TYPE => Some(PayloadKind::Blob),
        _ => None,
    }
}

/// The change set payload for `bundle` covering `(since, upto]`.
#[must_use]
pub fn encode_change_set(since: Time, upto: Time, bundle: &str) -> Vec<u8> {
    let w = WireChangeSet {
        bundle: bundle.to_string(),
        since,
        kind: CHANGESET_TYPE.to_string(),
        upto,
    };
    jcs(&w).unwrap_or_default()
}

/// The change set in `payload`, or `None` when it is not exactly the canonical wire form.
#[must_use]
pub fn decode_change_set(payload: &[u8]) -> Option<WireChangeSet> {
    let w: WireChangeSet = serde_json::from_slice(payload).ok()?;
    (w.kind == CHANGESET_TYPE && jcs(&w)? == payload).then_some(w)
}

/// The pull request payload.
#[must_use]
pub fn encode_pull(since: Time) -> Vec<u8> {
    encode_pull_wanting(since, &[])
}

/// The pull request payload that also names the blobs the asker lacks, sorted and without repeats.
#[must_use]
pub fn encode_pull_wanting(since: Time, want_blobs: &[String]) -> Vec<u8> {
    let mut want: Vec<String> = want_blobs.to_vec();
    want.sort();
    want.dedup();
    jcs(&WirePull {
        since,
        kind: PULL_TYPE.to_string(),
        want_blobs: want,
    })
    .unwrap_or_default()
}

/// The blob payload for `cid`, its stored `ciphertext` and its content `key`.
#[must_use]
pub fn encode_blob(cid: &str, ciphertext: &[u8], key: &[u8]) -> Vec<u8> {
    jcs(&WireBlob {
        cid: cid.to_string(),
        ciphertext: to_hex(ciphertext),
        key: to_hex(key),
        kind: BLOB_TYPE.to_string(),
    })
    .unwrap_or_default()
}

/// The blob in `payload` with its bytes decoded, or `None` when it is not exactly the canonical
/// wire form (hex in lower case, even length).
#[must_use]
pub fn decode_blob(payload: &[u8]) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let w: WireBlob = serde_json::from_slice(payload).ok()?;
    if w.kind != BLOB_TYPE || jcs(&w)? != payload {
        return None;
    }
    Some((w.cid.clone(), from_hex(&w.ciphertext)?, from_hex(&w.key)?))
}

fn to_hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let (hi, lo) = (p.first()?, p.get(1)?);
            let hi = char::from(*hi).to_digit(16)?;
            let lo = char::from(*lo).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// The pull request in `payload`, or `None` when it is not exactly the canonical wire form.
#[must_use]
pub fn decode_pull(payload: &[u8]) -> Option<WirePull> {
    let w: WirePull = serde_json::from_slice(payload).ok()?;
    (w.kind == PULL_TYPE && jcs(&w)? == payload).then_some(w)
}

/// A payload refused before any change set is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRefusal {
    /// Not exactly the wire form.
    Malformed,
    /// The model's refusal: the gate, or the TSP sender is not the peer.
    Sync(SyncRefusal),
}

impl WireRefusal {
    /// The rule id of the error reply.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::Malformed => PAYLOAD_MALFORMED,
            Self::Sync(r) => r.rule(),
        }
    }
}

/// `sender` is the peer named by the delegation: the TSP sender of a sync payload must be it.
///
/// # Errors
/// `sync/unknown-peer` for any other sender, the second relay included.
// @tg: implements:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP]]
pub fn check_sender(sd: &Side, sender: &str) -> Result<(), SyncRefusal> {
    if sender == sd.peer {
        Ok(())
    } else {
        Err(SyncRefusal::UnknownPeer)
    }
}

/// A pull request from the TSP sender `sender` at node time `t`: the cursor to export from, or
/// the refusal. The gate is checked first, as in `importCS`: a closed delegation answers nothing
/// from the side's file.
///
/// # Errors
/// `payload-malformed`, `sync/delegation-revoked` or `sync/unknown-peer`.
// @tg: implements:: [[openspec:owner-sync#Revoked node delegation stops sync]]
pub fn handle_pull(sd: &Side, sender: &str, payload: &[u8], t: Time) -> Result<Time, WireRefusal> {
    let pull = decode_pull(payload).ok_or(WireRefusal::Malformed)?;
    if !gate_open(sd, t) {
        return Err(WireRefusal::Sync(SyncRefusal::DelegationRevoked));
    }
    check_sender(sd, sender).map_err(WireRefusal::Sync)?;
    Ok(pull.since)
}
