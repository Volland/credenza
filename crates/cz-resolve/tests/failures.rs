//! Typed, bounded resolution failures (identity-resolution "Resolution failures are typed and
//! bounded"): 1 MiB, 10000 entries and 10 s per fetch.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, Role, resolution};
use cz_resolve::{FetchError, Resolver, ResolverConfig, read_bounded};
use std::cell::Cell;
use std::io::Read;
use std::time::Duration;

const LOG: &str = "https://example.com/alice/did.jsonl";
const DID: &str = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:example.com:alice";
const NOW: &str = "2027-03-01T00:00:00Z";

/// A body of `len` bytes produced lazily, counting what was read.
struct Huge<'a> {
    left: usize,
    read: &'a Cell<usize>,
}

impl Read for Huge<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left);
        buf[..n].fill(b'x');
        self.left -= n;
        self.read.set(self.read.get() + n);
        Ok(n)
    }
}

// @tg: verifies:: [[openspec:identity-resolution#Resolution failures are typed and bounded#Huge log]]
#[test]
fn failures_huge_log_stops_after_one_mib() {
    // The bounded reader every fetcher body goes through stops at the limit.
    let read = Cell::new(0);
    let body = Huge {
        left: 50 << 20,
        read: &read,
    };
    let err = read_bounded(body, 1 << 20, Duration::from_secs(10), || Duration::ZERO).unwrap_err();
    assert_eq!(err, FetchError::TooLarge);
    assert!(read.get() <= (1 << 20) + 8192, "read {} bytes", read.get());
    // Through the resolver: DocumentTooLarge, with the 1 MiB limit passed to the fetcher.
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(vec![b'x'; 50 << 20]));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    assert_eq!(
        r.resolve(DID, Role::Owner, ms(NOW)),
        Err(IdentityError::DocumentTooLarge)
    );
    assert_eq!(fetch.requests.borrow()[0].limit, 1 << 20);
}

#[test]
fn failures_too_many_entries() {
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(b"{}\n".repeat(10_001)));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    assert_eq!(
        r.resolve(DID, Role::Owner, ms(NOW)),
        Err(IdentityError::DocumentTooLarge)
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Resolution failures are typed and bounded#Slow host]]
#[test]
fn failures_slow_host_times_out_after_ten_seconds() {
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Throttled(100_000));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    assert_eq!(
        r.resolve(DID, Role::Owner, ms(NOW)),
        Err(IdentityError::Timeout)
    );
    assert_eq!(*fetch.throttled_for.borrow(), Some(Duration::from_secs(10)));
    // A short body at the same pace finishes in time.
    let clock = Cell::new(Duration::ZERO);
    let body = SlowReader {
        left: 5,
        clock: &clock,
    };
    assert_eq!(
        read_bounded(body, 1 << 20, Duration::from_secs(10), || clock.get()).unwrap(),
        b"{{{{{"
    );
}

#[test]
fn failures_are_typed() {
    let cases = [
        (FetchError::NotFound, IdentityError::NotFound),
        (FetchError::TooLarge, IdentityError::DocumentTooLarge),
        (FetchError::Timeout, IdentityError::Timeout),
        (
            FetchError::Status(500),
            IdentityError::ResolutionFailed {
                reason: resolution::HTTP_STATUS,
            },
        ),
        (
            FetchError::Tls,
            IdentityError::ResolutionFailed {
                reason: resolution::TLS,
            },
        ),
        (
            FetchError::Transport,
            IdentityError::ResolutionFailed {
                reason: resolution::TRANSPORT,
            },
        ),
    ];
    for (fetch_error, expected) in cases {
        let fetch = MockFetch::new();
        fetch.set(LOG, Serve::Fail(fetch_error.clone()));
        let r = Resolver::new(&fetch, ResolverConfig::default());
        assert_eq!(
            r.resolve(DID, Role::Owner, ms(NOW)),
            Err(expected),
            "{fetch_error:?}"
        );
    }
    // Nothing served: NotFound; a broken log: LogInvalid; a wrong method: UnsupportedDidMethod.
    let fetch = MockFetch::new();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    assert_eq!(
        r.resolve(DID, Role::Owner, ms(NOW)),
        Err(IdentityError::NotFound)
    );
    fetch.set(LOG, Serve::Body(b"not json\n".to_vec()));
    assert!(matches!(
        r.resolve(DID, Role::Owner, ms(NOW)),
        Err(IdentityError::LogInvalid { entry: 1, .. })
    ));
    assert!(matches!(
        r.resolve("did:example:123", Role::Owner, ms(NOW)),
        Err(IdentityError::UnsupportedDidMethod { .. })
    ));
    // A did:web document that is not JSON, or names another DID.
    fetch.set(
        "https://relay.example/.well-known/did.json",
        Serve::Body(b"<html>".to_vec()),
    );
    assert_eq!(
        r.resolve("did:web:relay.example", Role::Node, ms(NOW)),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::DOCUMENT_JSON
        })
    );
    fetch.set(
        "https://relay.example/.well-known/did.json",
        Serve::Body(br#"{"id":"did:web:other.example"}"#.to_vec()),
    );
    assert_eq!(
        r.resolve("did:web:relay.example", Role::Node, ms(NOW)),
        Err(IdentityError::ResolutionFailed {
            reason: resolution::DID_MISMATCH
        })
    );
}

#[test]
fn failures_witness_file_only_when_required() {
    // A valid log needs no witness file: one request.
    let w = webvh_log("example.com:alice", &[("2027-01-01T00:00:00Z", 11)]);
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(w.to_jsonl()));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    r.resolve(&did_of(&w), Role::Owner, ms(NOW)).unwrap();
    assert_eq!(fetch.urls(), [LOG]);
}
