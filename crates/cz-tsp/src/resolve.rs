//! The [`Resolver`] seam filled by identity resolution: [`DidResolver`] resolves a VID through
//! `cz-resolve` (`did:peer:2` from the identifier, `did:web` and `did:webvh` over an injected
//! [`Fetch`]) and reads the TSP keys and route from the document version valid at the node time
//! asked (notes N8).
//!
//! `cz-tsp` builds `cz-resolve` without its HTTPS client: the host passes the [`Fetch`]
//! (`cz_resolve::HttpsFetch` natively, a `fetch`-backed one in a browser), so the one network
//! exception stays in `cz-resolve` (design D14).

use cz_identity::{DidMethod, IdentityError, Role, did_method};
use cz_model::Time;
use cz_resolve::{Fetch, Resolution, ResolverConfig, timestamp};

use crate::keys::{ResolveFailure, ResolvedVid, Resolver};

/// A [`Resolver`] over `cz-resolve`, with its cache and node-time TTL.
pub struct DidResolver<F> {
    inner: cz_resolve::Resolver<F>,
}

impl<F: Fetch> DidResolver<F> {
    pub fn new(fetch: F, config: ResolverConfig) -> Self {
        DidResolver {
            inner: cz_resolve::Resolver::new(fetch, config),
        }
    }

    /// The `cz-resolve` resolver underneath: to seed it with versions the owner store holds, or
    /// to resolve a DID in a known role.
    pub fn resolver(&self) -> &cz_resolve::Resolver<F> {
        &self.inner
    }

    /// A seam over an existing `cz-resolve` resolver, keeping its cache.
    pub fn from_resolver(inner: cz_resolve::Resolver<F>) -> Self {
        DidResolver { inner }
    }

    /// The `cz-resolve` resolver underneath, with its cache.
    pub fn into_resolver(self) -> cz_resolve::Resolver<F> {
        self.inner
    }
}

/// The role a TSP counterparty's DID is resolved in. A TSP sender or recipient may hold any role,
/// so its method decides: `did:webvh` as an owner, `did:web` as a node, `did:peer:2` as a pairwise
/// or agent VID. The role a relationship requires is checked where that role is known (when the
/// relationship is formed, m2-relay-relationships), not on every envelope (notes N8).
fn role_of(vid: &str) -> Result<Role, IdentityError> {
    match did_method(vid)? {
        Some(DidMethod::Webvh) => Ok(Role::Owner),
        Some(DidMethod::Web) => Ok(Role::Node),
        Some(DidMethod::Peer2) => Ok(Role::Pairwise),
        None => Err(IdentityError::UnsupportedDidMethod {
            method: cz_identity::method_name(vid),
            role: "tsp",
        }),
    }
}

impl<F: Fetch> Resolver for DidResolver<F> {
    // @tg: implements:: [[openspec:tsp-messaging#Routes come from the owner's DID document]] {note: "keys and route from the document valid at node time"}
    fn resolve(&self, vid: &str, at: Time, refresh: bool) -> Result<ResolvedVid, ResolveFailure> {
        let fail = |e: IdentityError| ResolveFailure {
            vid: vid.to_string(),
            reason: e.to_string(),
        };
        let role = role_of(vid).map_err(fail)?;
        let now = i64::try_from(at).unwrap_or(i64::MAX);
        let r: Resolution = if refresh {
            self.inner.refresh(vid, role, now)
        } else {
            self.inner.resolve(vid, role, now)
        }
        .map_err(fail)?;
        let document = r
            .resolved
            .document_at(timestamp(now))
            .ok_or(ResolveFailure {
                vid: vid.to_string(),
                reason: "no document in force at this node time (deactivated or not yet valid)"
                    .to_string(),
            })?;
        ResolvedVid::from_document(document)
    }
}
