//! Opaque model objects (design D1, option "opaque objects"): each wraps a `cz-model` value, is
//! built with `from_json` and read with `to_json`, in the differential-oracle case format.

use crate::CredenzaError;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub(crate) fn from_json<T: DeserializeOwned>(json: &str) -> Result<T, CredenzaError> {
    serde_json::from_str(json).map_err(|e| CredenzaError::DecodeError(e.to_string()))
}

/// The JCS form of a model value: the bytes conformance compares.
pub(crate) fn to_json<T: Serialize>(v: &T) -> String {
    let plain = serde_json::to_vec(v).unwrap_or_default();
    match cz_crypto::jcs::canonicalize(&plain) {
        Ok(c) => String::from_utf8(c).unwrap_or_default(),
        // Model values hold no floats, so JCS cannot refuse them; fall back to serde's text.
        Err(_) => String::from_utf8(plain).unwrap_or_default(),
    }
}

macro_rules! opaque {
    ($(#[$doc:meta])* $name:ident, $inner:ty) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(pub(crate) $inner);

        impl $name {
            /// Decode from the oracle JSON format.
            pub fn from_json(json: &str) -> Result<Self, CredenzaError> {
                from_json(json).map(Self)
            }

            /// The JCS form of the value.
            pub fn to_json(&self) -> String {
                to_json(&self.0)
            }
        }
    };
}

opaque!(
    /// A store's state: protocols, grants, relationships and records (`cz_model::State`).
    State, cz_model::State);
opaque!(
    /// The owner's restrict-only policy (`cz_model::Policy`).
    Policy, cz_model::Policy);
opaque!(
    /// An inbound message (`cz_model::Message`).
    Message, cz_model::Message);
opaque!(
    /// A grant (`cz_model::Grant`).
    Grant, cz_model::Grant);
opaque!(
    /// A stored record (`cz_model::Record`).
    Record, cz_model::Record);
opaque!(
    /// The admission decision (`cz_model::Decision`).
    Decision, cz_model::Decision);
opaque!(
    /// The routed outcome on a host (`cz_model::Outcome`).
    Outcome, cz_model::Outcome);
