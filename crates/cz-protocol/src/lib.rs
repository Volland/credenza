//! Protocol definitions (m1-protocols-grants-policy, `protocol-definitions`): owner-signed
//! JSON-LD protocol documents identified by URI plus content hash, validated at install and
//! compiled to the M0 `Protocol` that `decide` and `route` take (design D1–D8, D25).
//!
//! Layers (design D2), each compiled separately:
//!
//! 1. `structure` and `$actions` → the M0 `Protocol` ([`compile()`]), the only layer `decide` sees
//!    directly;
//! 2. the closed SHACL subset ([`shapes`]), run at ingest's shapes step;
//! 3. named predicates ([`predicates`]), evaluated into `State.facts` before `decide`.
//!
//! The pure part (documents, identity, validation, compiler, shapes, predicates, versions, the
//! system protocols) builds on every target, wasm32 included. The store glue — install through
//! ingest ([`install`]), the installed protocols of an owner store ([`Installed`]), compiled inputs
//! over them ([`ProtocolInputs`]) and reply timeouts — needs the owner store and is built where it
//! is (not on wasm32, whose store host is wired separately; see notes).
#![forbid(unsafe_code)]

pub mod compile;
pub mod custody;
pub mod doc;
pub mod duration;
pub mod error;
pub mod identity;
pub mod named;
pub mod predicates;
pub mod rules;
pub mod shapes;
pub mod system;
pub mod validate;
pub mod versions;
pub mod vocab;

mod inputs;
mod install;
mod store;

pub use compile::{Compiled, Response, Retention, TypeSpec, check, compile, compile_full};
pub use doc::{ProtocolDoc, parse_protocol_doc};
pub use error::{InvalidProtocol, ProtocolError, UnsupportedShape};
pub use identity::{ProtocolId, protocol_hash};
pub use named::{DeclaredQuery, NamedParseError, declared_queries, parse_named_query, query_hash};
pub use predicates::{PredicateError, Predicates};
pub use shapes::{ShapeError, Shapes};
pub use system::{
    DID_HASH, GRANTS_HASH, POLICY_HASH, PROTOCOLS_HASH, PROTOCOLS_URI, RELATIONSHIPS_HASH,
    system_protocols,
};
pub use validate::{validate, validate_with};
pub use versions::check_install;

pub use inputs::{ProtocolInputs, type_rules};
pub use install::{InstallError, InstallOutcome, create_store, install};
pub use store::{
    Installed, InstalledProtocol, approved_queries, predicate_facts, record_timeouts, timeouts_due,
    verified_quads,
};
