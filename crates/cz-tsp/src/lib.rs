//! TSP messaging for Credenza (m2-tsp-identity group 3, adr:0020, adr:0022) over the pinned
//! `tsp_sdk` (PINS): the only party-to-party protocol.
//!
//! - [`envelope`]: size bound, parse and suite checks before decryption; the [`EnvelopeView`].
//! - [`seal`]: sealing by custody, nested and routed, from the owner's published route.
//! - [`receive`]: what a node does with an envelope (open, hold, forward), and how the owner core
//!   opens a held message.
//! - [`stage_one`]: envelope-stage policy over the [`EnvelopeView`] alone.
//! - [`admit`]: strict payload decoding and custody check before `cz_ingest::ingest`.
//! - [`chunk`]: data above the inline limit in CID-addressed chunks.
//! - [`author`]: the detached composite author signature.
//! - [`carrier`]: the byte-carrier [`Transport`] trait, the in-memory carrier, the browser
//!   carrier's cursor resume; native `tcp`, `tls`, `quic` and `http(s)` carriers behind the
//!   `native` feature.
//! - [`keys`]: party VIDs, their DID documents and the [`Resolver`] seam.
//! - [`resolve`]: [`DidResolver`], the seam filled by `cz-resolve`.
//!
//! The core builds without the SDK's `async` feature and for `wasm32-unknown-unknown`.
#![forbid(unsafe_code)]

// The composed ingest inputs are native-only (cz-core `compose`).
#[cfg(not(target_family = "wasm"))]
pub mod admit;
pub mod author;
pub mod carrier;
pub mod chunk;
pub mod envelope;
pub mod keys;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
pub mod native;
pub mod receive;
pub mod relationship;
pub mod resolve;
pub mod rules;
pub mod seal;
pub mod stage_one;

pub use carrier::{Transport, TransportError};
pub use envelope::{EnvelopeView, Limits, Refusal};
pub use keys::{KeyError, Pairwise, Party, ResolvedVid, Resolver, StaticResolver, TspKeys};
pub use resolve::DidResolver;
