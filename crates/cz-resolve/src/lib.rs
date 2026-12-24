//! DID resolution over HTTPS (m2-tsp-identity design D2, D4, D14): with `cz-tsp` and `cz-push`,
//! one of the three crates allowed a network dependency, and the only one that speaks HTTP for
//! identity.
//!
//! - [`Fetch`]: one bounded HTTPS GET, the resolver's only network operation. [`HttpsFetch`]
//!   (feature `https`, native targets) implements it with `ureq` over `rustls`; tests and wasm32
//!   hosts inject their own.
//! - [`Url`]: HTTPS only; `http://` (also as a redirect target) is
//!   `ResolutionFailed { reason: "insecure-transport" }`.
//! - [`Resolver`]: DIDs by role, `did:peer:2` without any request, `did:webvh` logs verified in
//!   full by `cz-identity` and required to extend what is known, `did:web` documents; a cache with
//!   a TTL and a stale limit in node time.
//! - [`Refusal`], [`check_route`], [`verify_author_at_receipt`]: the refusals the TSP layer
//!   records (`sender-unresolvable`, `route-not-current`, `author-signature`).
#![forbid(unsafe_code)]

mod fetch;
#[cfg(all(feature = "https", not(target_arch = "wasm32")))]
mod https;
mod refusal;
mod resolver;
mod url;

pub use fetch::{Fetch, FetchError, read_bounded};
#[cfg(all(feature = "https", not(target_arch = "wasm32")))]
pub use https::{ACCEPT, HttpsFetch, USER_AGENT, build_request};
pub use refusal::{
    AUTHOR_SIGNATURE, AUTHOR_UNRESOLVABLE, Refusal, SENDER_UNRESOLVABLE, check_route,
    verify_author_at_receipt,
};
pub use resolver::{Resolution, Resolved, Resolver, ResolverConfig, timestamp};
pub use url::Url;
