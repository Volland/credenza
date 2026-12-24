//! The resolution cache (identity-resolution "Resolution results expire by node time", design
//! D4): a TTL and a stale limit, both in node time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, Role};
use cz_model::Stage;
use cz_resolve::{FetchError, Resolver, ResolverConfig, SENDER_UNRESOLVABLE};

const LOG: &str = "https://example.com/alice/did.jsonl";
const T0: &str = "2027-03-01T00:00:00Z";

fn sender() -> (MockFetch, String) {
    let w = webvh_log("example.com:alice", &[("2027-01-01T00:00:00Z", 11)]);
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(w.to_jsonl()));
    (fetch, did_of(&w))
}

#[test]
fn cache_defaults() {
    let c = ResolverConfig::default();
    assert_eq!(c.ttl_ms, 300_000);
    assert_eq!(c.stale_limit_ms, 86_400_000);
    assert_eq!(c.max_bytes, 1 << 20);
    assert_eq!(c.timeout, std::time::Duration::from_secs(10));
}

// @tg: verifies:: [[openspec:identity-resolution#Resolution results expire by node time#Within TTL]]
#[test]
fn cache_within_ttl_one_request() {
    let (fetch, did) = sender();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let t0 = ms(T0);
    let first = r.resolve_sender(&did, Role::Owner, t0).unwrap();
    let second = r.resolve_sender(&did, Role::Owner, t0 + 1000).unwrap();
    assert!(!first.from_cache);
    assert!(second.from_cache && !second.stale);
    assert_eq!(fetch.count(), 1, "only one resolution request");
    // At the TTL, it re-resolves.
    r.resolve(&did, Role::Owner, t0 + 300_000).unwrap();
    assert_eq!(fetch.count(), 2);
}

#[test]
fn cache_ttl_is_configurable_per_deployment() {
    let (fetch, did) = sender();
    let r = Resolver::new(
        &fetch,
        ResolverConfig {
            ttl_ms: 5_000,
            ..ResolverConfig::default()
        },
    );
    let t0 = ms(T0);
    r.resolve(&did, Role::Owner, t0).unwrap();
    r.resolve(&did, Role::Owner, t0 + 4_999).unwrap();
    assert_eq!(fetch.count(), 1);
    r.resolve(&did, Role::Owner, t0 + 5_000).unwrap();
    assert_eq!(fetch.count(), 2);
}

// @tg: verifies:: [[openspec:identity-resolution#Resolution results expire by node time#Host down after TTL]]
#[test]
fn cache_host_down_after_ttl() {
    let (fetch, did) = sender();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let t0 = ms(T0);
    r.resolve(&did, Role::Owner, t0).unwrap();
    fetch.set(LOG, Serve::Fail(FetchError::Timeout));
    // TTL passed, host times out, last success younger than the stale limit: stored versions.
    let stale = r
        .resolve_sender(&did, Role::Owner, t0 + 86_400_000 - 1)
        .unwrap();
    assert!(stale.stale && stale.from_cache);
    assert!(stale.resolved.log().is_some());
    // Past the stale limit: refused at stage envelope with sender-unresolvable.
    let refusal = r
        .resolve_sender(&did, Role::Owner, t0 + 86_400_000)
        .unwrap_err();
    assert_eq!(refusal.stage, Stage::Envelope);
    assert_eq!(refusal.rule, SENDER_UNRESOLVABLE);
    assert_eq!(refusal.cause, Some(IdentityError::Timeout));
    // A sender never resolved before has no stored versions to fall back on.
    let fresh = Resolver::new(&fetch, ResolverConfig::default());
    assert_eq!(
        fresh
            .resolve_sender(&did, Role::Owner, t0)
            .unwrap_err()
            .rule,
        "sender-unresolvable"
    );
}

#[test]
fn cache_stale_versions_never_cover_a_bad_log() {
    let (fetch, did) = sender();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let t0 = ms(T0);
    r.resolve(&did, Role::Owner, t0).unwrap();
    // A host that serves a rewritten log after the TTL: the fork is reported, not hidden.
    let other = webvh_log("example.com:alice", &[("2027-01-01T00:00:00Z", 12)]);
    fetch.set(LOG, Serve::Body(other.to_jsonl()));
    let err = r.resolve(&did, Role::Owner, t0 + 300_000).unwrap_err();
    assert!(
        matches!(
            err,
            IdentityError::LogInvalid { .. } | IdentityError::LogForked { .. }
        ),
        "{err:?}"
    );
    // The known versions stay in force.
    fetch.set(LOG, Serve::Fail(FetchError::Transport));
    assert!(r.resolve(&did, Role::Owner, t0 + 300_001).unwrap().stale);
}

/// `refresh` fetches inside the TTL (a relay answered that it no longer hosts the owner), and
/// still falls back to the stored versions when the host is down.
#[test]
fn cache_refresh_skips_the_ttl() {
    let (fetch, did) = sender();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let t0 = ms(T0);
    r.resolve(&did, Role::Owner, t0).unwrap();
    let again = r.refresh(&did, Role::Owner, t0 + 1000).unwrap();
    assert!(!again.from_cache);
    assert_eq!(fetch.count(), 2, "refresh made a request inside the TTL");
    fetch.set(LOG, Serve::Fail(FetchError::Timeout));
    let stale = r.refresh(&did, Role::Owner, t0 + 2000).unwrap();
    assert!(stale.from_cache && stale.stale);
}
