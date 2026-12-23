//! The built-in protocol `credenza:grants` (design D5, D13): paths `grant`, `revocation`,
//! `request` and `request/decline`, compiled like any other protocol. Its model rules let anyone
//! with a relationship create at `grant`, `revocation` and `request` (owner-only `request/decline`);
//! who may actually write a grant or revoke one is the built-in write rule run after `decide`
//! ([`crate::GrantInputs`]), because a grant on another protocol never covers `credenza:grants`.
//! Its documents (revocations, requests) are JSON-LD under `urn:credenza:context:grants:v1`.

use cz_ingest::{ProtocolRef, TypeRules};
use cz_model::{Action, ActionRule, Custody, Protocol, TypeRule, Who};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::credential::{GrantScope, MAX_CREDENTIAL_BYTES};
use crate::refusal::GrantRefusal;
use crate::{CREDENTIALS_V2, GRANTS_CONTEXT};

/// The protocol URI.
pub const GRANTS_PROTOCOL: &str = "credenza:grants";
/// The protocol hash used until `cz-protocol` fixes the release hash of the built-in document
/// (protocol-definitions "System protocols are built in"); [`crate::GrantInputs::with_protocol`]
/// takes the real one.
pub const GRANTS_PROTOCOL_HASH: &str = "credenza:grants";
/// The path of grant records.
pub const PATH_GRANT: &str = "grant";
/// The path of revocation records.
pub const PATH_REVOCATION: &str = "revocation";
/// The path of grant requests.
pub const PATH_REQUEST: &str = "request";
/// The path of a request's decline (`request/decline`).
pub const PATH_DECLINE: &str = "decline";
/// The media type of every `credenza:grants` record's data.
pub const GRANTS_MEDIA_TYPE: &str = "application/ld+json";

/// The default protocol reference of `credenza:grants`.
pub fn default_protocol() -> ProtocolRef {
    ProtocolRef {
        uri: GRANTS_PROTOCOL.to_string(),
        hash: GRANTS_PROTOCOL_HASH.to_string(),
    }
}

fn anyone_creates() -> Vec<ActionRule> {
    vec![ActionRule {
        who: Who::Anyone,
        can: vec![Action::Create],
    }]
}

/// The paths of `credenza:grants`.
pub fn paths() -> Vec<Vec<String>> {
    vec![
        vec![PATH_GRANT.into()],
        vec![PATH_REVOCATION.into()],
        vec![PATH_REQUEST.into()],
        vec![PATH_REQUEST.into(), PATH_DECLINE.into()],
    ]
}

/// The M0 protocol of `credenza:grants` under `hash`: custody `node` (system protocols, D5).
// @tg: implements:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants]]
pub fn model_protocol(hash: &str) -> Protocol {
    let rule = |path: Vec<String>, actions| TypeRule {
        path,
        custody: Custody::Node,
        actions,
    };
    Protocol {
        hash: hash.to_string(),
        rules: vec![
            rule(vec![PATH_GRANT.into()], anyone_creates()),
            rule(vec![PATH_REVOCATION.into()], anyone_creates()),
            rule(vec![PATH_REQUEST.into()], anyone_creates()),
            rule(vec![PATH_REQUEST.into(), PATH_DECLINE.into()], Vec::new()),
        ],
    }
}

/// The type rules of every `credenza:grants` path: JSON-LD under the credentials and grants
/// contexts, custody `node`, kept forever.
pub fn type_rules() -> TypeRules {
    TypeRules::default()
        .formats(&[GRANTS_MEDIA_TYPE])
        .contexts(&[CREDENTIALS_V2, GRANTS_CONTEXT])
        .max_size(u64::try_from(MAX_CREDENTIAL_BYTES).unwrap_or(u64::MAX))
        .custody(Custody::Node)
}

/// A revocation record's data: `{"@context": [grants v1], "type": "CredenzaRevocation",
/// "revokes": <grant id>}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationDoc {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub ty: String,
    pub revokes: String,
}

impl RevocationDoc {
    /// The revocation of grant `id`.
    pub fn of(id: &str) -> Self {
        RevocationDoc {
            context: vec![GRANTS_CONTEXT.into()],
            ty: "CredenzaRevocation".into(),
            revokes: id.into(),
        }
    }

    /// Parses a revocation record's data.
    ///
    /// # Errors
    ///
    /// `grant-malformed`.
    pub fn parse(bytes: &[u8]) -> Result<Self, GrantRefusal> {
        let d: RevocationDoc = serde_json::from_slice(bytes)
            .map_err(|e| GrantRefusal::malformed(format!("revocation: {e}")))?;
        if d.context != [GRANTS_CONTEXT] || d.ty != "CredenzaRevocation" || d.revokes.is_empty() {
            return Err(GrantRefusal::malformed(
                "revocation: context, type or revokes",
            ));
        }
        Ok(d)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// A grant request's data (grant-lifecycle "Grant requests need owner approval"): the proposed
/// scope and the request's time to live in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GrantRequestDoc {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub ty: String,
    pub scope: GrantScope,
    /// Seconds of node time before an unanswered request times out.
    pub request_ttl: u64,
}

impl GrantRequestDoc {
    /// A request for `scope`, timing out after `ttl_secs`.
    pub fn new(scope: GrantScope, ttl_secs: u64) -> Self {
        GrantRequestDoc {
            context: vec![CREDENTIALS_V2.into(), GRANTS_CONTEXT.into()],
            ty: "CredenzaGrantRequest".into(),
            scope,
            request_ttl: ttl_secs,
        }
    }

    /// Parses a request record's data.
    ///
    /// # Errors
    ///
    /// `grant-malformed`.
    pub fn parse(bytes: &[u8]) -> Result<Self, GrantRefusal> {
        let d: GrantRequestDoc = serde_json::from_slice(bytes)
            .map_err(|e| GrantRefusal::malformed(format!("request: {e}")))?;
        if d.context != [CREDENTIALS_V2, GRANTS_CONTEXT] || d.ty != "CredenzaGrantRequest" {
            return Err(GrantRefusal::malformed("request: context or type"));
        }
        if crate::credential::instant_ms(&d.scope.valid_from).is_none() {
            return Err(GrantRefusal::malformed("request: scope.validFrom"));
        }
        Ok(d)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// The unsigned message (record-ingest signed-form `message`) writing `data` at `path` of
/// `protocol` by `author`, with an optional `parent` record, created at `date_created`.
pub fn record_message(
    author: &str,
    protocol: &ProtocolRef,
    path: &[&str],
    data: Option<&[u8]>,
    parent: Option<&str>,
    date_created: &str,
) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("op".into(), json!("create"));
    m.insert("author".into(), json!(author));
    m.insert(
        "protocol".into(),
        json!({"uri": protocol.uri, "hash": protocol.hash}),
    );
    m.insert("path".into(), json!(path));
    m.insert("dateCreated".into(), json!(date_created));
    if let Some(d) = data {
        m.insert("dataCid".into(), json!(cz_store::Cid::of(d).to_string()));
        m.insert("dataFormat".into(), json!(GRANTS_MEDIA_TYPE));
    }
    if let Some(p) = parent {
        m.insert("parent".into(), json!(p));
    }
    Value::Object(m)
}
