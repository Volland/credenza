//! The resolver's network surface (identity-resolution "Resolution is the only HTTPS exchange"):
//! GET only, HTTPS only, no credentials, nothing of the owner in the request. Every test runs over
//! the recording mock or builds requests without sending them: no network.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, Role, resolution};
use cz_resolve::{HttpsFetch, Resolver, ResolverConfig, Url, build_request};
use std::time::Duration;

const NOW: &str = "2027-03-01T00:00:00Z";

// @tg: verifies:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange#Request shape]]
#[test]
fn fetch_surface_request_shape() {
    let w = webvh_log("example.com:alice", &[("2027-01-01T00:00:00Z", 11)]);
    let did = did_of(&w);
    let fetch = MockFetch::new();
    fetch.set(
        "https://example.com/alice/did.jsonl",
        Serve::Body(w.to_jsonl()),
    );
    let r = Resolver::new(&fetch, ResolverConfig::default());
    r.resolve(&did, Role::Owner, ms(NOW)).unwrap();
    let reqs = fetch.requests.borrow();
    assert_eq!(reqs.len(), 1, "exactly one request");
    let req = &reqs[0];
    assert_eq!(req.method, "GET");
    assert_eq!(req.url, "https://example.com/alice/did.jsonl");
    assert_eq!(req.body, None);
    assert!(req.headers.is_empty());
    assert_eq!(req.limit, 1 << 20);
    assert_eq!(req.timeout, Duration::from_secs(10));

    // The native client's request for that URL: GET, no body, and no Authorization or Cookie.
    let url = Url::parse(&req.url).unwrap();
    let http = build_request(&url).unwrap();
    assert_eq!(http.method(), http::Method::GET);
    assert_eq!(
        http.uri().to_string(),
        "https://example.com/alice/did.jsonl"
    );
    assert!(http.headers().get(http::header::AUTHORIZATION).is_none());
    assert!(http.headers().get(http::header::COOKIE).is_none());
    assert!(http.headers().is_empty());
}

#[test]
fn fetch_surface_native_client_validates_tls_and_follows_nothing() {
    let f = HttpsFetch::with_roots(Vec::new());
    let c = f.config();
    assert!(c.https_only());
    assert!(!c.tls_config().disable_verification());
    assert_eq!(
        c.max_redirects(),
        0,
        "the resolver follows redirects itself"
    );
    assert!(
        c.proxy().is_none(),
        "no proxy (and its credentials) from the environment"
    );
    assert!(!c.save_redirect_history());
}

// @tg: verifies:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange#Plain HTTP]]
#[test]
fn fetch_surface_plain_http_redirect_is_insecure_transport() {
    let fetch = MockFetch::new();
    fetch.set(
        "https://relay.example/.well-known/did.json",
        Serve::Redirect("http://relay.example/.well-known/did.json".into()),
    );
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let err = r
        .resolve("did:web:relay.example", Role::Node, ms(NOW))
        .unwrap_err();
    assert_eq!(
        err,
        IdentityError::ResolutionFailed {
            reason: resolution::INSECURE_TRANSPORT
        }
    );
    // The http:// URL itself was never requested.
    assert_eq!(fetch.urls(), ["https://relay.example/.well-known/did.json"]);
}

#[test]
fn fetch_surface_urls_are_https_without_credentials() {
    assert_eq!(
        Url::parse("http://example.com/did.json"),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::INSECURE_TRANSPORT
        })
    );
    assert_eq!(
        Url::parse("HTTP://example.com/did.json"),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::INSECURE_TRANSPORT
        })
    );
    assert_eq!(
        Url::parse("ftp://example.com/did.json"),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::INSECURE_TRANSPORT
        })
    );
    for bad in [
        "https://user:pass@example.com/did.json",
        "https:///did.json",
        "https://example.com/did.json#frag",
        "https://exa mple.com/",
        "example.com/did.json",
    ] {
        assert!(
            matches!(
                Url::parse(bad),
                Err(IdentityError::ResolutionFailed {
                    reason: resolution::BAD_URL
                })
            ),
            "{bad}"
        );
    }
    let base = Url::parse("https://Relay.Example/.well-known/did.json").unwrap();
    assert_eq!(base.origin(), "https://relay.example");
    assert_eq!(
        base.join("/moved/did.json").unwrap().as_str(),
        "https://relay.example/moved/did.json"
    );
    assert_eq!(
        base.join("//other.example/did.json").unwrap().as_str(),
        "https://other.example/did.json"
    );
}

#[test]
fn fetch_surface_https_redirects_are_followed_and_bounded() {
    let doc = serde_json::json!({"id": "did:web:relay.example"});
    let fetch = MockFetch::new();
    fetch.set(
        "https://relay.example/.well-known/did.json",
        Serve::Redirect("/v2/did.json".into()),
    );
    fetch.set(
        "https://relay.example/v2/did.json",
        Serve::Body(serde_json::to_vec(&doc).unwrap()),
    );
    let r = Resolver::new(&fetch, ResolverConfig::default());
    r.resolve("did:web:relay.example", Role::Node, ms(NOW))
        .unwrap();
    assert_eq!(fetch.count(), 2);

    let looping = MockFetch::new();
    looping.set(
        "https://relay.example/.well-known/did.json",
        Serve::Redirect("https://relay.example/.well-known/did.json".into()),
    );
    let r = Resolver::new(&looping, ResolverConfig::default());
    assert_eq!(
        r.resolve("did:web:relay.example", Role::Node, ms(NOW)),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::TOO_MANY_REDIRECTS
        })
    );
    assert_eq!(looping.count(), 4, "the first request and three redirects");
}
