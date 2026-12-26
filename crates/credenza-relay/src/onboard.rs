//! Onboarding over TSP with a node delegation (relay-host "Owners onboard over TSP with a node
//! delegation", design D3).
//!
//! An owner becomes hosted by sending the relay's node VID, over a TSP relationship, an `onboard`
//! request: its own `did:webvh` log (signed for import, as every owner import is), and a
//! `credenza:grants` write it authored carrying a `CredenzaGrant` issued by the owner to the node
//! VID with `process` and `read`. The relay checks the grant's shape before anything is created,
//! then creates the owner file, imports the owner's log, ingests the grant through the same
//! pipeline as every write (proof, chain and scope checks included) and registers the owner. Any
//! failure refuses with `(admission, "onboard-invalid")` and leaves no file behind; onboarding
//! again keeps the file and stores the new grant.

use cz_grants::GrantCredential;
use cz_ingest::{
    DidSource, ImportOutcome, IngestOutcome, OwnerSignature, SignedMessage, decode_message,
};
use cz_model::{Action, GrantKind, Stage};
use cz_store::{NodeTime, StoreName};

use crate::system::Registration;
use crate::{Relay, RelayError};

/// The refusal reason of every failed onboarding.
pub const ONBOARD_INVALID: &str = "onboard-invalid";
/// The refusal reason of an `onboard` payload that is not exactly the wire form.
pub const PAYLOAD_MALFORMED: &str = "payload-malformed";

/// The `onboard` payload on the wire: exactly these fields, binary values in multibase
/// base64url (`u…`). There is no field for key material, and an unknown field refuses the whole
/// payload, so an owner's private key can be neither offered nor stored.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OnboardWire {
    did_log: String,
    #[serde(default)]
    witness: Option<String>,
    import_signature: String,
    grant_write: String,
}

/// An `onboard` request, as received over TSP.
pub struct OnboardRequest<'a> {
    /// The TSP sender, verified by the envelope; it must be the onboarding owner VID.
    pub sender: &'a str,
    /// Whether the node VID holds an accepted TSP relationship with the sender.
    pub related: bool,
    /// The owner's `did:webvh` log and its witness file, when the log needs one.
    pub did_log: &'a [u8],
    pub witness: Option<&'a [u8]>,
    /// The owner's composite signature over the log's import request.
    pub import_signature: &'a str,
    /// The owner's signed `credenza:grants` write at path `grant` carrying the node delegation.
    pub grant_write: Vec<u8>,
}

/// What onboarding did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardOutcome {
    /// The owner is hosted: `endpoint` is its assigned TSP endpoint, `grant_id` the delegation
    /// in force, `created` whether this request created the owner file.
    Hosted {
        endpoint: String,
        grant_id: String,
        created: bool,
    },
    /// Refused with `(stage, reason)`; no file was created.
    Refused { stage: Stage, reason: String },
}

fn refused() -> OnboardOutcome {
    OnboardOutcome::Refused {
        stage: Stage::Admission,
        reason: ONBOARD_INVALID.to_string(),
    }
}

/// The node delegation a well-formed request carries: its id, or `None` when the write or the
/// grant is not an owner-issued delegation to `node_vid` with `process` and `read`.
fn delegation(owner: &str, node_vid: &str, write: &[u8]) -> Option<String> {
    let d = decode_message(write).ok()?;
    let m = &d.message;
    let is_grant_write = m.op == Action::Create
        && m.author == owner
        && m.protocol.uri == cz_grants::GRANTS_PROTOCOL
        && m.path == [cz_grants::protocol::PATH_GRANT];
    let g = GrantCredential::parse(d.data.as_deref()?).ok()?;
    let c = &g.credential;
    let ok = is_grant_write
        && c.issuer == owner
        && c.subject.id == node_vid
        && c.kind == GrantKind::Delegation
        && c.scope.actions.contains(&Action::Process)
        && c.scope.actions.contains(&Action::Read);
    ok.then_some(g.id)
}

fn malformed() -> OnboardOutcome {
    OnboardOutcome::Refused {
        stage: Stage::Admission,
        reason: PAYLOAD_MALFORMED.to_string(),
    }
}

impl Relay {
    /// Onboards from an `onboard` payload as received over TSP from `sender` (verified by the
    /// envelope), `related` saying whether the node VID holds an accepted relationship with it. A
    /// payload that is not exactly the wire form is refused `(admission, "payload-malformed")`
    /// before anything is stored.
    ///
    /// # Errors
    ///
    /// As [`Relay::onboard`].
    // @tg: implements:: [[openspec:relay-host#The relay never holds owner keys]] {note: "closed onboard payload"}
    pub fn onboard_payload(
        &self,
        sender: &str,
        related: bool,
        payload: &[u8],
        now: NodeTime,
    ) -> Result<OnboardOutcome, RelayError> {
        let Ok(w) = serde_json::from_slice::<OnboardWire>(payload) else {
            return Ok(malformed());
        };
        let witness = match w.witness.as_deref().map(cz_ingest::decode_base64url) {
            None => None,
            Some(Some(b)) => Some(b),
            Some(None) => return Ok(malformed()),
        };
        let (Some(did_log), Some(grant_write)) = (
            cz_ingest::decode_base64url(&w.did_log),
            cz_ingest::decode_base64url(&w.grant_write),
        ) else {
            return Ok(malformed());
        };
        self.onboard(
            &OnboardRequest {
                sender,
                related,
                did_log: &did_log,
                witness: witness.as_deref(),
                import_signature: &w.import_signature,
                grant_write,
            },
            now,
        )
    }

    /// The TSP endpoint assigned to `owner_vid`: the relay's base endpoint and the owner's store
    /// name.
    pub fn endpoint_of(&self, owner_vid: &str) -> String {
        format!(
            "{}/o/{}",
            self.endpoint.trim_end_matches('/'),
            StoreName::for_vid(owner_vid).as_hex()
        )
    }

    /// Onboards the sender of `req` at node time `now`.
    ///
    /// # Errors
    ///
    /// A store, ingest or I/O failure (a file this call created is removed first).
    // @tg: implements:: [[openspec:relay-host#Owners onboard over TSP with a node delegation]]
    pub fn onboard(
        &self,
        req: &OnboardRequest<'_>,
        now: NodeTime,
    ) -> Result<OnboardOutcome, RelayError> {
        let owner = req.sender;
        if !req.related {
            return Ok(refused());
        }
        let Some(grant_id) = delegation(owner, &self.node_vid, &req.grant_write) else {
            return Ok(refused());
        };
        let hosted = self
            .system
            .registration(owner)?
            .is_some_and(|r| r.offboarded_at.is_none());
        let tenant = if hosted {
            self.tenant(owner)?
        } else {
            self.tenants.create(owner)?
        };
        let result = tenant.write(&crate::tenants::FixedNow(now.0), |store, at| {
            let source = DidSource::Webvh {
                log: req.did_log,
                witness: req.witness,
            };
            let sig = OwnerSignature {
                signer: owner,
                signature: req.import_signature,
            };
            if let ImportOutcome::Refused { .. } = cz_ingest::import_did(store, &sig, &source, at)?
            {
                return Ok::<bool, RelayError>(false);
            }
            let base = cz_core::Base::new();
            let signed = SignedMessage {
                payload: req.grant_write.clone(),
                sender: Some(owner.to_string()),
                sealed_to: cz_model::Custody::Node,
                presentation: None,
            };
            let out = cz_core::ingest(store, signed, &base, Some(&self.node_vid), at)?;
            Ok(matches!(
                out,
                IngestOutcome::Admitted { .. } | IngestOutcome::Existing { .. }
            ))
        });
        let ok = match result {
            Ok(ok) => ok,
            Err(e) => {
                if !hosted {
                    self.tenants.discard(owner)?;
                }
                return Err(e);
            }
        };
        if !ok {
            if !hosted {
                self.tenants.discard(owner)?;
            }
            return Ok(refused());
        }
        let onboarded_at = match self.system.registration(owner)? {
            Some(r) if hosted => r.onboarded_at,
            _ => now.0,
        };
        self.system.register(&Registration {
            owner_vid: owner.to_string(),
            grant_id: grant_id.clone(),
            onboarded_at,
            offboarded_at: None,
        })?;
        Ok(OnboardOutcome::Hosted {
            endpoint: self.endpoint_of(owner),
            grant_id,
            created: !hosted,
        })
    }
}
