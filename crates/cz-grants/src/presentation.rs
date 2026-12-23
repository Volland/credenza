//! Verifiable presentations of grants (design D11, D16): on first contact the author presents its
//! chain in a presentation it holds and signs; a relay presents the author's relay grant in a
//! presentation the relay (the TSP sender) holds and signs.

use cz_crypto::composite::{CompositeSigningKey, CryptoError};
use cz_store::NodeTime;
use rand_core::CryptoRng;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::credential::{GrantCredential, MAX_CREDENTIAL_BYTES, ParsedGrant};
use crate::proof::{AUTHENTICATION, KeyResolver, ProofFailure, issuer_proof_ok, verify_document};
use crate::refusal::{GrantError, GrantRefusal};
use crate::{CREDENTIALS_V2, GRANTS_CONTEXT};

/// The presentation's `type`.
pub const PRESENTATION_TYPE: &str = "VerifiablePresentation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(rename = "@context")]
    context: Vec<String>,
    #[serde(rename = "type")]
    types: Vec<String>,
    holder: String,
    #[serde(rename = "verifiableCredential")]
    credentials: Vec<Value>,
    proof: Value,
}

/// A parsed presentation of grant credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presentation {
    pub holder: String,
    pub grants: Vec<ParsedGrant>,
    value: Value,
}

/// A presented grant and its issuer-proof result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    pub grant: ParsedGrant,
    pub proof_ok: bool,
}

impl Presentation {
    /// Parses a presentation: `@context` `[credentials v2, grants v1]`, `type`
    /// `["VerifiablePresentation"]`, a `holder`, one or more grant credentials, one proof.
    ///
    /// # Errors
    ///
    /// `grant-presentation-invalid` for a malformed presentation; `grant-malformed` for a
    /// malformed credential inside it.
    pub fn parse(bytes: &[u8]) -> Result<Presentation, GrantRefusal> {
        if bytes.len() > MAX_CREDENTIAL_BYTES.saturating_mul(8) {
            return Err(GrantRefusal::presentation("presentation too large"));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| GrantRefusal::presentation(format!("not JSON: {e}")))?;
        let w: Wire = serde_json::from_value(value.clone())
            .map_err(|e| GrantRefusal::presentation(e.to_string()))?;
        if w.context != [CREDENTIALS_V2, GRANTS_CONTEXT] {
            return Err(GrantRefusal::presentation("@context"));
        }
        if w.types != [PRESENTATION_TYPE] {
            return Err(GrantRefusal::presentation("type"));
        }
        if !w.holder.starts_with("did:") {
            return Err(GrantRefusal::presentation("holder is not a DID"));
        }
        if w.credentials.is_empty() {
            return Err(GrantRefusal::presentation("no credential"));
        }
        if !w.proof.is_object() {
            return Err(GrantRefusal::presentation("proof is not one object"));
        }
        let grants = w
            .credentials
            .into_iter()
            .map(GrantCredential::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Presentation {
            holder: w.holder,
            grants,
            value,
        })
    }

    /// Verifies the holder's composite proof at node time `now`, then each grant's issuer proof.
    ///
    /// # Errors
    ///
    /// `grant-presentation-invalid` when the holder's proof is malformed, unresolvable or fails;
    /// `issuer-unresolvable` or `grant-malformed` from a grant's proof; a store failure.
    pub fn verify(
        &self,
        keys: &dyn KeyResolver,
        now: NodeTime,
    ) -> Result<Vec<VerifiedGrant>, GrantError> {
        self.verify_holder(keys, now)?;
        self.grants
            .iter()
            .map(|g| {
                Ok(VerifiedGrant {
                    proof_ok: issuer_proof_ok(&g.value, &g.credential.issuer, keys, now)?,
                    grant: g.clone(),
                })
            })
            .collect()
    }
}

impl Presentation {
    /// Verifies the holder's composite proof (purpose `authentication`) at node time `now`.
    ///
    /// # Errors
    ///
    /// `grant-presentation-invalid` when it is malformed, unresolvable or fails; a store failure.
    pub fn verify_holder(&self, keys: &dyn KeyResolver, now: NodeTime) -> Result<(), GrantError> {
        match verify_document(&self.value, &self.holder, AUTHENTICATION, keys, now)? {
            Ok(true) => Ok(()),
            Ok(false) => Err(GrantRefusal::presentation("holder proof fails").into()),
            Err(ProofFailure::Malformed(r)) => Err(GrantRefusal::presentation(r).into()),
            Err(ProofFailure::Unresolvable) => {
                Err(GrantRefusal::presentation("holder key unresolvable").into())
            }
        }
    }
}

/// A presentation by `holder` of `credentials` (signed grant credentials), signed by `key` as `vm`.
///
/// # Errors
///
/// A signing failure.
pub fn present<R: CryptoRng + ?Sized>(
    holder: &str,
    credentials: &[Value],
    key: &CompositeSigningKey,
    vm: &str,
    created: &str,
    rng: &mut R,
) -> Result<Value, CryptoError> {
    let vp = json!({
        "@context": [CREDENTIALS_V2, GRANTS_CONTEXT],
        "type": [PRESENTATION_TYPE],
        "holder": holder,
        "verifiableCredential": credentials,
    });
    crate::proof::sign_document(&vp, key, vm, created, AUTHENTICATION, rng)
}
