//! `CredenzaGrant` credentials (grant-lifecycle "Grants are CredenzaGrant credentials", design D9,
//! D14): the closed credential, its id, and the total mapping to the M0 `Grant`.

use cz_identity::Timestamp;
use cz_model::{Action, Cond, Filter, Grant, GrantKind, Scope, Window};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::refusal::GrantRefusal;
use crate::{COMPOSITE_SUITE, CREDENTIALS_V2, GRANTS_CONTEXT};

/// The largest credential (or presentation) read, in bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 256 * 1024;

/// The credential's `type`.
pub const GRANT_TYPES: [&str; 2] = ["VerifiableCredential", "CredenzaGrant"];

/// `credentialSubject`: the grantee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSubject {
    pub id: String,
}

/// The closed `scope` of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GrantScope {
    /// The protocol, in hash form.
    pub protocol: String,
    pub protocol_path: Vec<String>,
    pub actions: Vec<Action>,
    /// The record filter in the model's JSON encoding; absent is `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Filter>,
    /// RFC 3339 UTC instant.
    pub valid_from: String,
    /// RFC 3339 UTC instant; absent is unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// The condition in the model's JSON encoding; absent is `always`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Cond>,
    /// How many further links may follow; absent is 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_delegate: Option<u64>,
    /// Whether records added before `validFrom` are visible; absent is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<bool>,
}

/// A `CredenzaGrant` verifiable credential (W3C VC 2.0), closed: any other field is refused.
// @tg: implements:: [[openspec:grant-lifecycle#Grants are CredenzaGrant credentials]]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub issuer: String,
    #[serde(rename = "credentialSubject")]
    pub subject: CredentialSubject,
    pub kind: GrantKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Value>,
}

/// A parsed, well-formed grant credential with its id and model window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGrant {
    pub credential: GrantCredential,
    /// The JSON value as received.
    pub value: Value,
    /// Its JCS bytes: the bytes the grant id hashes and the record keeps.
    pub jcs: Vec<u8>,
    /// The sha2-256 multihash of [`ParsedGrant::jcs`], multibase base58btc (`zQm…`).
    pub id: String,
    /// `scope.validFrom`/`validUntil` in node-time milliseconds.
    pub window: Window,
}

/// The grant id of a credential's JCS bytes: the sha2-256 multihash (`0x12 0x20 ‖ digest`) in
/// multibase base58btc.
pub fn grant_id(jcs: &[u8]) -> String {
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(&Sha256::digest(jcs));
    format!("z{}", bs58::encode(mh).into_string())
}

/// Milliseconds since the epoch of an RFC 3339 UTC instant at or after 1970.
pub fn instant_ms(s: &str) -> Option<u64> {
    Timestamp::from_rfc3339(s).and_then(|t| u64::try_from(t.unix_millis()).ok())
}

/// The RFC 3339 instant of node time `ms` (milliseconds only when not whole seconds).
pub fn rfc3339_of_ms(ms: u64) -> Option<String> {
    let secs = i64::try_from(ms / 1000).ok()?;
    let nanos = u32::try_from((ms % 1000) * 1_000_000).ok()?;
    let t = Timestamp::from_unix(secs, nanos)?;
    let s = t.to_rfc3339();
    // Round-trip check: years past 9999 do not parse back.
    (instant_ms(&s) == Some(ms)).then_some(s)
}

fn has_null(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.iter().any(has_null),
        Value::Object(m) => m.values().any(has_null),
        _ => false,
    }
}

fn is_did(s: &str) -> bool {
    s.starts_with("did:") && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl GrantCredential {
    /// Parses and checks a grant credential from its JSON bytes.
    ///
    /// # Errors
    ///
    /// `Malformed` naming the field or error: unknown or missing field, null, wrong `@context` or
    /// `type`, a non-DID issuer or subject, an invalid instant, no proof, several proofs, or a proof
    /// that is not composite (`ProofTooWeak`).
    pub fn parse(bytes: &[u8]) -> Result<ParsedGrant, GrantRefusal> {
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(GrantRefusal::malformed("credential too large"));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| GrantRefusal::malformed(format!("not JSON: {e}")))?;
        Self::from_value(value)
    }

    /// Parses and checks a grant credential from its JSON value (see [`GrantCredential::parse`]).
    ///
    /// # Errors
    ///
    /// As [`GrantCredential::parse`].
    pub fn from_value(value: Value) -> Result<ParsedGrant, GrantRefusal> {
        if has_null(&value) {
            return Err(GrantRefusal::malformed("null field"));
        }
        let credential: GrantCredential = serde_json::from_value(value.clone())
            .map_err(|e| GrantRefusal::malformed(e.to_string()))?;
        let window = credential.check()?;
        let jcs = cz_crypto::jcs::canonicalize_value(&value)
            .map_err(|_| GrantRefusal::malformed("no canonical form"))?;
        Ok(ParsedGrant {
            id: grant_id(&jcs),
            credential,
            value,
            jcs,
            window,
        })
    }

    /// The checks beyond the closed field set; returns the model window.
    fn check(&self) -> Result<Window, GrantRefusal> {
        if self.context != [CREDENTIALS_V2, GRANTS_CONTEXT] {
            return Err(GrantRefusal::malformed(format!(
                "@context must be [{CREDENTIALS_V2}, {GRANTS_CONTEXT}]"
            )));
        }
        if self.types != GRANT_TYPES {
            return Err(GrantRefusal::malformed(
                "type must be [VerifiableCredential, CredenzaGrant]",
            ));
        }
        if !is_did(&self.issuer) {
            return Err(GrantRefusal::malformed("issuer is not a DID"));
        }
        if !is_did(&self.subject.id) {
            return Err(GrantRefusal::malformed("credentialSubject.id is not a DID"));
        }
        if self.parent.as_deref().is_some_and(str::is_empty) {
            return Err(GrantRefusal::malformed("parent is empty"));
        }
        let start = instant_ms(&self.scope.valid_from)
            .ok_or_else(|| GrantRefusal::malformed("scope.validFrom is not an RFC 3339 instant"))?;
        let stop = match &self.scope.valid_until {
            Some(u) => Some(instant_ms(u).ok_or_else(|| {
                GrantRefusal::malformed("scope.validUntil is not an RFC 3339 instant")
            })?),
            None => None,
        };
        match &self.proof {
            None => return Err(GrantRefusal::malformed("proof missing")),
            Some(Value::Object(p)) => {
                if p.get("cryptosuite").and_then(Value::as_str) != Some(COMPOSITE_SUITE) {
                    return Err(GrantRefusal::malformed("ProofTooWeak"));
                }
            }
            Some(Value::Array(_)) => {
                return Err(GrantRefusal::malformed(
                    "a grant carries exactly one composite proof",
                ));
            }
            Some(_) => return Err(GrantRefusal::malformed("proof is not an object")),
        }
        Ok(Window { start, stop })
    }

    /// The credential of a model grant, without proof (the reverse of the mapping table, for
    /// fixtures and the round trip): absent `conditions` for `always`, absent `filter` for `any`,
    /// `mayDelegate` and `history` only when not their defaults.
    ///
    /// # Errors
    ///
    /// `Malformed` when a window bound has no RFC 3339 form (past year 9999).
    pub fn from_model(g: &Grant) -> Result<GrantCredential, GrantRefusal> {
        let instant = |ms: u64| {
            rfc3339_of_ms(ms).ok_or_else(|| GrantRefusal::malformed("window out of range"))
        };
        Ok(GrantCredential {
            context: vec![CREDENTIALS_V2.into(), GRANTS_CONTEXT.into()],
            types: GRANT_TYPES.iter().map(|s| (*s).to_string()).collect(),
            issuer: g.issuer.clone(),
            subject: CredentialSubject {
                id: g.grantee.clone(),
            },
            kind: g.kind,
            parent: g.parent.clone(),
            scope: GrantScope {
                protocol: g.scope.protocol.clone(),
                protocol_path: g.scope.path.clone(),
                actions: g.scope.actions.clone(),
                filter: (g.scope.filter != Filter::Any).then(|| g.scope.filter.clone()),
                valid_from: instant(g.scope.window.start)?,
                valid_until: match g.scope.window.stop {
                    Some(s) => Some(instant(s)?),
                    None => None,
                },
                conditions: (g.scope.condition != Cond::Always).then(|| g.scope.condition.clone()),
                may_delegate: (g.scope.depth != 0).then_some(g.scope.depth),
                history: g.scope.history.then_some(true),
            },
            proof: None,
        })
    }

    /// The credential as JSON (with its proof, if any).
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// The model scope of a credential scope, with its window parsed; `None` when an instant does not
/// parse.
pub fn scope_of(s: &GrantScope) -> Option<Scope> {
    let window = Window {
        start: instant_ms(&s.valid_from)?,
        stop: match &s.valid_until {
            Some(u) => Some(instant_ms(u)?),
            None => None,
        },
    };
    Some(model_scope(s, window))
}

fn model_scope(s: &GrantScope, window: Window) -> Scope {
    Scope {
        protocol: s.protocol.clone(),
        path: s.protocol_path.clone(),
        actions: s.actions.clone(),
        window,
        depth: s.may_delegate.unwrap_or(0),
        history: s.history.unwrap_or(false),
        condition: s.conditions.clone().unwrap_or(Cond::Always),
        filter: s.filter.clone().unwrap_or(Filter::Any),
    }
}

/// The M0 `Grant` of a stored credential (design D9 mapping table): total, a pure function of the
/// credential and the issuer-proof result.
// @tg: implements:: [[openspec:grant-lifecycle#Grant ingest yields the model grant]]
pub fn to_model(g: &ParsedGrant, proof_ok: bool) -> Grant {
    let c = &g.credential;
    Grant {
        id: g.id.clone(),
        kind: c.kind,
        issuer: c.issuer.clone(),
        grantee: c.subject.id.clone(),
        scope: model_scope(&c.scope, g.window),
        parent: c.parent.clone(),
        proof_ok,
    }
}

impl ParsedGrant {
    /// [`to_model`].
    pub fn to_model(&self, proof_ok: bool) -> Grant {
        to_model(self, proof_ok)
    }
}
