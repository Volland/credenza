//! Install errors (protocol-definitions "Protocol documents are validated at install", "Shapes use
//! a closed SHACL subset"). Pointers are RFC 6901 JSON Pointers into the document.

/// A document refused at install: where (`pointer`) and why (`reason`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid protocol at {pointer}: {reason}")]
pub struct InvalidProtocol {
    pub pointer: String,
    pub reason: String,
}

/// A shape using a SHACL feature outside the closed subset, named by `feature` (`sh:pattern`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported shape feature {feature} at {pointer}")]
pub struct UnsupportedShape {
    pub pointer: String,
    pub feature: String,
}

/// Why a protocol document is not installed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error(transparent)]
    Invalid(#[from] InvalidProtocol),
    #[error(transparent)]
    UnsupportedShape(#[from] UnsupportedShape),
}

impl ProtocolError {
    /// The refusal rule ingest records for this error.
    pub fn rule(&self) -> &'static str {
        match self {
            ProtocolError::Invalid(_) => crate::rules::INVALID_PROTOCOL,
            ProtocolError::UnsupportedShape(_) => crate::rules::UNSUPPORTED_SHAPE,
        }
    }

    /// The detail ingest records beside the rule: the reason, or the unsupported feature.
    pub fn detail(&self) -> &str {
        match self {
            ProtocolError::Invalid(e) => &e.reason,
            ProtocolError::UnsupportedShape(e) => &e.feature,
        }
    }

    pub fn pointer(&self) -> &str {
        match self {
            ProtocolError::Invalid(e) => &e.pointer,
            ProtocolError::UnsupportedShape(e) => &e.pointer,
        }
    }
}

/// An [`InvalidProtocol`] at `pointer`.
pub(crate) fn invalid(pointer: impl Into<String>, reason: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid(InvalidProtocol {
        pointer: pointer.into(),
        reason: reason.into(),
    })
}

/// An [`UnsupportedShape`] at `pointer`.
pub(crate) fn unsupported(pointer: impl Into<String>, feature: impl Into<String>) -> ProtocolError {
    ProtocolError::UnsupportedShape(UnsupportedShape {
        pointer: pointer.into(),
        feature: feature.into(),
    })
}

/// `base` extended by one RFC 6901 reference token.
pub(crate) fn child(base: &str, token: &str) -> String {
    let mut s = String::with_capacity(base.len() + token.len() + 1);
    s.push_str(base);
    s.push('/');
    for c in token.chars() {
        match c {
            '~' => s.push_str("~0"),
            '/' => s.push_str("~1"),
            c => s.push(c),
        }
    }
    s
}
