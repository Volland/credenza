//! One flat error enum whose variants are the core's errors (design D1). The bindings expose each
//! variant as a typed host error whose code is the variant name.

/// A facade error: the variant is the stable code, the string a human-readable detail.
// @tg: implements:: [[openspec:language-bindings#Errors are typed and panics do not cross]]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredenzaError {
    #[error("MalformedSignature: {0}")]
    MalformedSignature(String),
    #[error("SignatureInvalid: {0}")]
    SignatureInvalid(String),
    #[error("OpenFailed: {0}")]
    OpenFailed(String),
    #[error("ProofTooWeak: {0}")]
    ProofTooWeak(String),
    #[error("NoVerifiedProof: {0}")]
    NoVerifiedProof(String),
    #[error("ContextMismatch: {0}")]
    ContextMismatch(String),
    #[error("UnknownContext: {0}")]
    UnknownContext(String),
    #[error("InputTooLarge: {0}")]
    InputTooLarge(String),
    #[error("CanonicalizationLimit: {0}")]
    CanonicalizationLimit(String),
    /// Not valid JSON-LD (cz-jsonld `InvalidDocument`; the detail is the W3C error code).
    #[error("InvalidDocument: {0}")]
    InvalidDocument(String),
    #[error("DecodeError: {0}")]
    DecodeError(String),
    #[error("KeyUnwrapFailed: {0}")]
    KeyUnwrapFailed(String),
    /// An internal failure, including a contained panic; never carries a panic payload.
    #[error("InternalError: {0}")]
    InternalError(String),
}

impl CredenzaError {
    /// The stable code: the variant name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedSignature(_) => "MalformedSignature",
            Self::SignatureInvalid(_) => "SignatureInvalid",
            Self::OpenFailed(_) => "OpenFailed",
            Self::ProofTooWeak(_) => "ProofTooWeak",
            Self::NoVerifiedProof(_) => "NoVerifiedProof",
            Self::ContextMismatch(_) => "ContextMismatch",
            Self::UnknownContext(_) => "UnknownContext",
            Self::InputTooLarge(_) => "InputTooLarge",
            Self::CanonicalizationLimit(_) => "CanonicalizationLimit",
            Self::InvalidDocument(_) => "InvalidDocument",
            Self::DecodeError(_) => "DecodeError",
            Self::KeyUnwrapFailed(_) => "KeyUnwrapFailed",
            Self::InternalError(_) => "InternalError",
        }
    }

    /// Every code, in declaration order (for the bindings' manifest and tests).
    pub const CODES: [&'static str; 13] = [
        "MalformedSignature",
        "SignatureInvalid",
        "OpenFailed",
        "ProofTooWeak",
        "NoVerifiedProof",
        "ContextMismatch",
        "UnknownContext",
        "InputTooLarge",
        "CanonicalizationLimit",
        "InvalidDocument",
        "DecodeError",
        "KeyUnwrapFailed",
        "InternalError",
    ];
}

/// A failure reported by a host callback (keystore locked, context store unavailable).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("host error: {0}")]
pub struct HostError(pub String);

impl From<cz_crypto::composite::CryptoError> for CredenzaError {
    fn from(e: cz_crypto::composite::CryptoError) -> Self {
        use cz_crypto::composite::CryptoError as E;
        match e {
            E::MalformedSignature(why) => Self::MalformedSignature(why.into()),
            E::SignatureInvalid => Self::SignatureInvalid(e.to_string()),
            E::NonCanonicalPayload => Self::DecodeError(e.to_string()),
            E::SigningFailed => Self::InternalError(e.to_string()),
        }
    }
}

impl From<cz_crypto::seal::SealError> for CredenzaError {
    fn from(e: cz_crypto::seal::SealError) -> Self {
        use cz_crypto::seal::SealError as E;
        match e {
            E::OpenFailed => Self::OpenFailed(e.to_string()),
            E::SealFailed => Self::InternalError(e.to_string()),
            E::InvalidPublicKey => Self::DecodeError(e.to_string()),
        }
    }
}

impl From<cz_model::Failure> for CredenzaError {
    fn from(f: cz_model::Failure) -> Self {
        use cz_model::Failure as F;
        match f {
            F::SignatureInvalid => Self::SignatureInvalid("inbound proof failed".into()),
            F::NoVerifiedProof => Self::NoVerifiedProof("no proof verified".into()),
            F::ProofTooWeak => Self::ProofTooWeak("proof set below the required strength".into()),
        }
    }
}

impl From<cz_jsonld::JsonLdError> for CredenzaError {
    fn from(e: cz_jsonld::JsonLdError) -> Self {
        use cz_jsonld::JsonLdError as E;
        let detail = e.to_string();
        match e {
            E::ContextMismatch { .. } => Self::ContextMismatch(detail),
            E::UnknownContext { .. } => Self::UnknownContext(detail),
            E::InputTooLarge { .. } => Self::InputTooLarge(detail),
            E::CanonicalizationLimit { .. } => Self::CanonicalizationLimit(detail),
            E::InvalidDocument { code } => Self::InvalidDocument(code),
        }
    }
}

impl From<cz_crypto::jcs::JcsError> for CredenzaError {
    fn from(e: cz_crypto::jcs::JcsError) -> Self {
        Self::DecodeError(e.to_string())
    }
}
