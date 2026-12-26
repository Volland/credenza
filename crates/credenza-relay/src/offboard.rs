//! Export and offboarding (relay-host "Owners can export and leave", design D7).
//!
//! An owner asks over TSP for an export of its relay-held partition: every change set of its
//! owner file since transaction 0, in the `tiramemsu-changeset/1` form, inside a
//! `credenza-relay-export/1` payload signed with the node VID's composite key (`#key-1`), which
//! the owner's core verifies against the node's DID document before it merges the change set.
//!
//! To leave, the owner sends a revocation of its node delegation, signed with its own key (the
//! relay holds no owner key, so it cannot revoke for it). The relay ingests it, which ends node
//! processing from that node time, and marks the owner offboarded: from then on every message
//! for it is refused `(envelope, "unknown-owner")`, exactly as for a VID never hosted. For a
//! 30-day grace period the owner can still export, so its receipts stay available; then
//! [`Relay::sweep_offboarded`] deletes the owner file, blobs, erasure log and backups and replaces
//! the registry and routing entries with a keyed tombstone ([`crate::tombstone`]).

use cz_crypto::composite::CompositePublicKey;
use cz_ingest::{IngestOutcome, SignedMessage};
use cz_model::{Custody, Stage};
use cz_store::NodeTime;
use cz_store::tiramemsu::{ChangeSet, ChangeSetFormat as _, ExportOptions};
use serde_json::{Value as J, json};

use crate::keystore::NodeKeystore;
use crate::quota::DAY_MS;
use crate::system::Registration;
use crate::tenants::FixedNow;
use crate::tombstone::Tombstone;
use crate::{Relay, RelayError};

/// How long an offboarded owner's data is kept: 30 days of node time.
pub const GRACE_MS: i64 = 30 * DAY_MS;
/// The format string of an export payload.
pub const EXPORT_FORMAT: &str = "credenza-relay-export/1";
/// The refusal reason of an offboarding request that is not the owner revoking its delegation.
pub const OFFBOARD_INVALID: &str = "offboard-invalid";

/// An export: a JSON payload and the node's composite signature over it (canonicalized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBundle {
    pub payload: Vec<u8>,
    pub signature: String,
}

impl ExportBundle {
    /// The bundle on the wire: `{"payload": <the payload JSON>, "sig": <signature>}`.
    ///
    /// # Errors
    ///
    /// A payload that is not JSON.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RelayError> {
        let payload: J = serde_json::from_slice(&self.payload).map_err(io)?;
        serde_json::to_vec(&json!({"payload": payload, "sig": self.signature})).map_err(io)
    }

    /// Reads the wire form back.
    ///
    /// # Errors
    ///
    /// Bytes that are not the wire form.
    pub fn from_bytes(bytes: &[u8]) -> Result<ExportBundle, RelayError> {
        let j: J = serde_json::from_slice(bytes).map_err(io)?;
        let (Some(payload), Some(sig)) = (j.get("payload"), j.get("sig").and_then(J::as_str))
        else {
            return Err(bad("an export bundle has `payload` and `sig`"));
        };
        Ok(ExportBundle {
            payload: serde_json::to_vec(payload).map_err(io)?,
            signature: sig.to_string(),
        })
    }
}

/// What a verified export holds.
#[derive(Debug, Clone)]
pub struct VerifiedExport {
    pub owner: String,
    pub node: String,
    pub change_set: ChangeSet,
}

/// Verifies an export as the owner's core does: the composite signature under the node's `#key-1`
/// (`node_key`, from the node VID's DID document), the format, and that it is `owner`'s export
/// from `node`. Returns the change set to merge.
///
/// # Errors
///
/// A signature that does not verify, another format, owner or node, or a malformed change set.
// @tg: implements:: [[openspec:relay-host#Owners can export and leave]] {note: "verify on the core"}
pub fn verify_export(
    bundle: &ExportBundle,
    node_key: &CompositePublicKey,
    owner: &str,
    node: &str,
) -> Result<VerifiedExport, RelayError> {
    cz_crypto::composite::verify(node_key, &bundle.payload, &bundle.signature)
        .map_err(|e| bad(format!("export signature: {e}")))?;
    let j: J = serde_json::from_slice(&bundle.payload).map_err(io)?;
    let field = |k: &str| j.get(k).and_then(J::as_str).unwrap_or_default().to_string();
    if field("format") != EXPORT_FORMAT || field("owner") != owner || field("node") != node {
        return Err(bad("not this owner's export from this node"));
    }
    let cs = j
        .get("changeSet")
        .ok_or_else(|| bad("no change set"))
        .and_then(|c| ChangeSet::from_json(c).map_err(|e| bad(e.to_string())))?;
    Ok(VerifiedExport {
        owner: field("owner"),
        node: field("node"),
        change_set: cs,
    })
}

/// An offboarding request received over TSP: the envelope's verified sender and the owner-signed
/// revocation of the node delegation.
#[derive(Debug, Clone)]
pub struct OffboardRequest<'a> {
    pub sender: &'a str,
    pub revocation_write: Vec<u8>,
}

/// What offboarding did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffboardOutcome {
    /// Offboarded at node time `at`; the owner's data is deleted from `delete_after` on.
    Offboarded { at: i64, delete_after: i64 },
    /// Nothing changed.
    Refused { stage: Stage, reason: String },
}

fn refused(reason: &str) -> OffboardOutcome {
    OffboardOutcome::Refused {
        stage: Stage::Admission,
        reason: reason.to_string(),
    }
}

fn io(e: serde_json::Error) -> RelayError {
    RelayError::Io(e.into())
}

fn bad(m: impl Into<String>) -> RelayError {
    RelayError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        m.into(),
    ))
}

/// Whether `write` revokes grant `grant_id` and is authored by `owner`.
fn revokes(write: &[u8], owner: &str, grant_id: &str) -> bool {
    let Ok(d) = cz_ingest::decode_message(write) else {
        return false;
    };
    let m = &d.message;
    m.author == owner
        && m.protocol.uri == cz_grants::GRANTS_PROTOCOL
        && m.path == [cz_grants::protocol::PATH_REVOCATION]
        && d.data
            .as_deref()
            .and_then(|b| cz_grants::RevocationDoc::parse(b).ok())
            .is_some_and(|r| r.revokes == grant_id)
}

impl Relay {
    /// `owner_vid`'s registration when its data is still held at node time `now`: hosted, or
    /// offboarded less than [`GRACE_MS`] ago.
    fn held(&self, owner_vid: &str, now: i64) -> Result<Registration, RelayError> {
        match self.system.registration(owner_vid)? {
            Some(r)
                if r.offboarded_at
                    .is_none_or(|t| now < t.saturating_add(GRACE_MS)) =>
            {
                Ok(r)
            }
            _ => Err(RelayError::UnknownOwner),
        }
    }

    /// Exports `owner_vid`'s relay partition at node time `now`: every change set of its owner
    /// file since transaction 0, signed with the node's composite key. Allowed while the owner is
    /// hosted and during its grace period.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, keys that are not this node's, or a store failure.
    // @tg: implements:: [[openspec:relay-host#Owners can export and leave]] {note: "export"}
    pub fn export_owner(
        &self,
        owner_vid: &str,
        keys: &NodeKeystore,
        now: NodeTime,
    ) -> Result<ExportBundle, RelayError> {
        self.held(owner_vid, now.0)?;
        self.check_keys(keys)?;
        let tenant = self.tenants.open_held(owner_vid)?;
        let cs = tenant.quiesced(|store| {
            // a file made before origins were set gets the node origin now (idempotent)
            store.db().set_origin(crate::tenants::RELAY_ORIGIN)?;
            store.db().export_changes(0, &ExportOptions::default())
        })?;
        let payload = serde_json::to_vec(&json!({
            "format": EXPORT_FORMAT,
            "owner": owner_vid,
            "node": self.node_vid,
            "exportedAt": now.0,
            "changeSet": cs.to_json(),
        }))
        .map_err(io)?;
        let signature = keys.sign(&payload)?;
        Ok(ExportBundle { payload, signature })
    }

    /// Offboards the request's sender at node time `now`: its revocation of the node delegation
    /// is ingested in its file, then it is marked offboarded, so every later message for it is
    /// refused `unknown-owner`. Anything but the hosted owner revoking the delegation it onboarded
    /// with is refused, and nothing changes.
    ///
    /// # Errors
    ///
    /// A store, ingest or system-file failure.
    // @tg: implements:: [[openspec:relay-host#Owners can export and leave]] {note: "offboard"}
    pub fn offboard(
        &self,
        req: &OffboardRequest<'_>,
        now: NodeTime,
    ) -> Result<OffboardOutcome, RelayError> {
        let reg = match self.system.registration(req.sender)? {
            Some(r) if r.offboarded_at.is_none() => r,
            _ => return Ok(refused(OFFBOARD_INVALID)),
        };
        if !revokes(&req.revocation_write, req.sender, &reg.grant_id) {
            return Ok(refused(OFFBOARD_INVALID));
        }
        let tenant = self.tenant(req.sender)?;
        let (out, at) = tenant.write(&FixedNow(now.0), |store, at| {
            let base = crate::serve::base_of(store)?;
            let signed = SignedMessage {
                payload: req.revocation_write.clone(),
                sender: Some(req.sender.to_string()),
                sealed_to: Custody::Node,
                presentation: None,
            };
            let out = cz_core::ingest(store, signed, &base, Some(&self.node_vid), at)?;
            Ok::<_, RelayError>((out, at.0))
        })?;
        if !matches!(out, IngestOutcome::Admitted { .. }) {
            return Ok(refused(OFFBOARD_INVALID));
        }
        drop(tenant);
        self.system.register(&Registration {
            offboarded_at: Some(at),
            ..reg
        })?;
        Ok(OffboardOutcome::Offboarded {
            at,
            delete_after: at.saturating_add(GRACE_MS),
        })
    }

    /// Deletes every owner whose grace period ended by node time `now`: its owner file, blobs,
    /// erasure log and backups, then replaces its registry, routing and count entries with a
    /// tombstone under `keys`' tombstone key. Returns the owner VIDs deleted.
    ///
    /// # Errors
    ///
    /// An owner file in use, or an I/O or system-file failure.
    // @tg: implements:: [[openspec:relay-host#Owners can export and leave]] {note: "deletion after the grace period"}
    pub fn sweep_offboarded(
        &self,
        keys: &NodeKeystore,
        now: NodeTime,
    ) -> Result<Vec<String>, RelayError> {
        self.check_keys(keys)?;
        let mut deleted = Vec::new();
        for r in self.system.owners()? {
            let Some(t) = r.offboarded_at else { continue };
            if now.0 < t.saturating_add(GRACE_MS) {
                continue;
            }
            self.tenants.close(&r.owner_vid)?;
            self.tenants.discard(&r.owner_vid)?;
            let log = self
                .tenants
                .host()
                .erasure_log_path(&cz_store::StoreName::for_vid(&r.owner_vid));
            if log.exists() {
                std::fs::remove_file(log)?;
            }
            let backups = self.backup_dir(&r.owner_vid);
            if backups.exists() {
                std::fs::remove_dir_all(backups)?;
            }
            self.system.retire_owner(
                &r.owner_vid,
                &Tombstone {
                    tag: keys.tombstone_key().tag(&r.owner_vid),
                    offboarded_at: t,
                    deleted_at: now.0,
                },
            )?;
            deleted.push(r.owner_vid);
        }
        Ok(deleted)
    }
}
