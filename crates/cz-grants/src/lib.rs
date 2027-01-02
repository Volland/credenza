//! The grant lifecycle (m1-protocols-grants-policy, `grant-lifecycle`): grants are W3C VC 2.0
//! `CredenzaGrant` credentials under the pinned context `urn:credenza:context:grants:v1`, stored as
//! records under the built-in protocol `credenza:grants` and mapped, one each, to the M0 `Grant`
//! the proven `decide` takes (design D9).
//!
//! - [`GrantCredential`]: the closed credential, its id (sha2-256 multihash of its JCS form) and
//!   [`to_model`].
//! - [`check_write`]: attenuation, issuer links and `maxDepth` when a grant is written (D10),
//!   reusing `cz-authz::within`; [`revoke`]: the revocation subtree (D12).
//! - [`Presentation`]: an inline chain on first contact (D11) and relay grants as holder-signed
//!   evidence (D16).
//! - [`GrantInputs`]: compiled inputs over the owner store, and the hooks ingest calls (the
//!   built-in write rule of `credenza:grants`, revocation with `revokedBy`, node delegation).
//! - [`who_let_in`] and [`admitted_by`]: traceability.
//!
//! Every write goes through `cz_ingest::ingest` (adr:0024); this crate decides, ingest writes.
#![forbid(unsafe_code)]

pub mod check;
pub mod credential;
pub mod inputs;
pub mod node;
pub mod presentation;
pub mod proof;
pub mod protocol;
pub mod read;
pub mod refusal;
pub mod requests;
pub mod trace;

pub use check::{
    DEFAULT_MAX_DEPTH, attenuation_failure, check_write, may_revoke, relay_shape, revoke, subtree,
};
pub use credential::{
    CredentialSubject, GrantCredential, GrantScope, ParsedGrant, grant_id, to_model,
};
pub use inputs::{GrantInputs, LoadedGrant, load_grants};
pub use node::{node_delegation_valid, node_delegations, node_may_process};
pub use presentation::{Presentation, VerifiedGrant, present};
pub use proof::{KeyResolver, PROOF_CREATED_IN_FUTURE, StoreKeys, issuer_proof_ok, sign_document};
pub use protocol::{
    GRANTS_MEDIA_TYPE, GRANTS_PROTOCOL, GRANTS_PROTOCOL_HASH, GrantRequestDoc, RevocationDoc,
    model_protocol, record_message,
};
pub use read::read_under;
pub use refusal::{GrantError, GrantRefusal};
pub use requests::{PendingRequest, requests};
pub use trace::{admitted_by, who_let_in};

/// The W3C VC 2.0 context.
pub const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";
/// The grant context (design D14), built into `cz-jsonld`'s pin manifest.
pub const GRANTS_CONTEXT: &str = "urn:credenza:context:grants:v1";
/// The cryptosuite of every grant and presentation proof: composite, both halves required.
pub const COMPOSITE_SUITE: &str = cz_identity::COMPOSITE_JCS_V1;
