//! `PolicyDocument`: the owner's policy as a JSON-LD document under the pinned context
//! `urn:credenza:context:policy:v1` (design D23). Closed: an unknown field is refused. The
//! constructs the language does not have (`allow`, `grant`, `override`) are read only so that they
//! can be refused by name (`allow-not-supported`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compile::{PolicyCompileError, Reason};
use crate::{POLICY_CONTEXT, POLICY_TYPE};

/// A policy document.
// @tg: implements:: [[openspec:policy-records#Policy is an owner-signed record]] {note: "the document; owner-only in cz-core"}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// `"urn:credenza:context:policy:v1"` (or a one-element array of it).
    #[serde(rename = "@context")]
    pub context: Value,
    /// `"PolicyDocument"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// The rules, in document order.
    #[serde(default)]
    pub rules: Vec<RuleDoc>,
    /// The issuers `issuer-untrusted` trusts.
    #[serde(
        default,
        rename = "trustedIssuers",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub trusted_issuers: Vec<String>,
    /// The VIDs `blocked` holds for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// The limits of `size-exceeded`, `rate-exceeded` and `quota-exceeded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitsDoc>,
    /// Relationship settings: `mode`, `nodeMayAccept`, `cooldown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationships: Option<RelationshipsDoc>,
    /// Delegation settings: `maxDepth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<DelegationDoc>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Value>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Value>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<Value>,
}

/// One rule as written: `{id, stage, deny}` for `envelope` and `admission` rules, `{id, stage:
/// "post", when, effect}` for post-admission effects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDoc {
    pub id: String,
    /// `envelope`, `admission` or `post`.
    pub stage: String,
    /// The condition under which an `envelope` or `admission` rule refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<Value>,
    /// The condition under which a `post` rule's effect applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Value>,
    /// The effect of a `post` rule: `{"retention": ...}` or `{"notify": {}}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Value>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Value>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Value>,
    /// Not part of the language: refused with `allow-not-supported`.
    #[serde(default, rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<Value>,
}

/// Envelope limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LimitsDoc {
    /// `size-exceeded` holds for an envelope larger than this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_envelope_bytes: Option<u64>,
    /// `rate-exceeded`: at most `count` messages per sender in a sliding window of `window` ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateDoc>,
    /// `quota-exceeded`: at most this many bytes of data per sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
}

/// A sliding rate window (design D22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateDoc {
    pub count: u64,
    /// Window length in milliseconds of node time.
    pub window: u64,
}

/// Relationship settings (design D24).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RelationshipsDoc {
    /// `"auto"`, `"ownerApproved"` or `{"vpGated": "<predicate>"}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_may_accept: Option<bool>,
    /// Milliseconds of node time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown: Option<u64>,
}

/// Delegation settings (design D24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DelegationDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u64>,
}

impl PolicyDocument {
    /// An empty policy document (no rules, every setting at its default).
    pub fn empty() -> PolicyDocument {
        PolicyDocument {
            context: Value::String(POLICY_CONTEXT.to_string()),
            type_: POLICY_TYPE.to_string(),
            rules: Vec::new(),
            trusted_issuers: Vec::new(),
            blocked: Vec::new(),
            limits: None,
            relationships: None,
            delegation: None,
            allow: None,
            grant: None,
            override_: None,
        }
    }

    /// Parses a policy document from JSON bytes.
    ///
    /// # Errors
    ///
    /// `malformed` for bytes that are not a closed policy document.
    pub fn from_slice(bytes: &[u8]) -> Result<PolicyDocument, PolicyCompileError> {
        serde_json::from_slice(bytes)
            .map_err(|e| PolicyCompileError::document(Reason::Malformed, e.to_string()))
    }

    /// Parses a policy document from a JSON value.
    ///
    /// # Errors
    ///
    /// `malformed` for a value that is not a closed policy document.
    pub fn from_value(v: &Value) -> Result<PolicyDocument, PolicyCompileError> {
        PolicyDocument::deserialize(v)
            .map_err(|e| PolicyCompileError::document(Reason::Malformed, e.to_string()))
    }

    /// The document as JSON bytes.
    ///
    /// # Errors
    ///
    /// Never in practice: every field serializes.
    pub fn to_vec(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Whether `@context` names the policy context.
    pub fn context_ok(&self) -> bool {
        match &self.context {
            Value::String(s) => s == POLICY_CONTEXT,
            Value::Array(a) => matches!(a.as_slice(), [Value::String(s)] if s == POLICY_CONTEXT),
            _ => false,
        }
    }
}
