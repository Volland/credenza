//! Shared fixtures of the cz-resolve tests: a recording mock [`Fetch`] (no network in tests), and
//! did:webvh logs built with cz-identity's writer.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use chacha20::ChaCha20Rng;
use cz_crypto::composite::CompositeSigningKey;
use cz_identity::{LogMethod, LogWriter, Signer, Timestamp, composite_multikey, ed25519_multikey};
use cz_resolve::{Fetch, FetchError, Url};
use rand_core::SeedableRng;
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::Duration;

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn t(s: &str) -> Timestamp {
    Timestamp::from_rfc3339(s).unwrap()
}

/// Node time (epoch ms) of an RFC 3339 instant.
pub fn ms(s: &str) -> i64 {
    t(s).unix_millis()
}

pub fn ed(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

pub fn composite(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
}

/// One GET the resolver made: the trait has no method, header or body parameter, so a recorded
/// request is exactly this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub method: &'static str,
    pub url: String,
    pub limit: usize,
    pub timeout: Duration,
    pub body: Option<Vec<u8>>,
    pub headers: Vec<(String, String)>,
}

/// What the mock host serves for a URL.
#[derive(Debug, Clone)]
pub enum Serve {
    Body(Vec<u8>),
    Redirect(String),
    Fail(FetchError),
    /// A body sent at one byte per second of (simulated) time.
    Throttled(usize),
}

/// A mock host: serves what was set per URL and records every request.
#[derive(Default)]
pub struct MockFetch {
    serve: RefCell<BTreeMap<String, Serve>>,
    pub requests: RefCell<Vec<Recorded>>,
    /// Simulated seconds a throttled response took before it failed.
    pub throttled_for: RefCell<Option<Duration>>,
}

impl MockFetch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, url: &str, s: Serve) {
        self.serve.borrow_mut().insert(url.to_string(), s);
    }

    pub fn count(&self) -> usize {
        self.requests.borrow().len()
    }

    pub fn urls(&self) -> Vec<String> {
        self.requests
            .borrow()
            .iter()
            .map(|r| r.url.clone())
            .collect()
    }
}

impl Fetch for MockFetch {
    fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError> {
        self.requests.borrow_mut().push(Recorded {
            method: "GET",
            url: url.as_str().to_string(),
            limit,
            timeout,
            body: None,
            headers: Vec::new(),
        });
        match self.serve.borrow().get(url.as_str()).cloned() {
            None => Err(FetchError::NotFound),
            Some(Serve::Body(b)) => {
                // A well-behaved fetcher stops reading after `limit` bytes.
                if b.len() > limit {
                    Err(FetchError::TooLarge)
                } else {
                    Ok(b)
                }
            }
            Some(Serve::Redirect(l)) => Err(FetchError::Redirect { location: l }),
            Some(Serve::Fail(e)) => Err(e),
            Some(Serve::Throttled(len)) => {
                // One byte per simulated second, through the same bounded reader as HttpsFetch.
                let clock = std::cell::Cell::new(Duration::ZERO);
                let reader = SlowReader {
                    left: len,
                    clock: &clock,
                };
                let r = cz_resolve::read_bounded(reader, limit, timeout, || clock.get());
                *self.throttled_for.borrow_mut() = Some(clock.get());
                r
            }
        }
    }
}

/// A reader that yields one byte per call and advances a simulated clock by one second.
pub struct SlowReader<'a> {
    pub left: usize,
    pub clock: &'a std::cell::Cell<Duration>,
}

impl std::io::Read for SlowReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        self.clock.set(self.clock.get() + Duration::from_secs(1));
        buf[0] = b'{';
        self.left -= 1;
        Ok(1)
    }
}

pub fn params(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => panic!("parameters must be an object"),
    }
}

/// A DID document whose only method, `#key-<seed>`, is composite key `seed` (so a rotated key's
/// method is removed from later versions).
pub fn doc(did: &str, seed: u8) -> Value {
    let key = format!("{did}#key-{seed}");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [{
            "id": key, "type": "Multikey", "controller": did,
            "publicKeyMultibase": composite_multikey(&composite(seed).public_key()),
        }],
        "authentication": [key],
        "assertionMethod": [key],
    })
}

/// A standard did:webvh log at `location` (`example.com:alice`), updated by Ed25519 key 1, whose
/// document key is composite key `steps[i].1` from `steps[i].0` on.
pub fn webvh_log(location: &str, steps: &[(&str, u8)]) -> LogWriter {
    let key = ed(1);
    let did = format!("did:webvh:{{SCID}}:{location}");
    let (first, rest) = steps.split_first().unwrap();
    let mut w = LogWriter::create(
        LogMethod::Standard,
        t(first.0),
        params(json!({"updateKeys": [ed25519_multikey(&key.verifying_key())]})),
        doc(&did, first.1),
        &Signer::Ed25519(&key),
        &mut rng(1),
        |_| {},
    )
    .unwrap();
    for &(time, seed) in rest {
        let did = w.last_state().unwrap()["id"].as_str().unwrap().to_string();
        w.append(
            t(time),
            params(json!({})),
            doc(&did, seed),
            &Signer::Ed25519(&key),
            &mut rng(1),
            |_| {},
        )
        .unwrap();
    }
    w
}

/// The DID of a writer's log.
pub fn did_of(w: &LogWriter) -> String {
    w.last_state().unwrap()["id"].as_str().unwrap().to_string()
}

/// The JSON payload a test author signs.
pub fn message(n: u32, date_created: &str) -> Value {
    json!({"op": "create", "path": ["thread"], "n": n, "dateCreated": date_created})
}

/// A composite signature by key `seed` over `payload`.
pub fn sign(seed: u8, payload: &Value) -> String {
    composite(seed)
        .sign(&serde_json::to_vec(payload).unwrap(), &mut rng(seed))
        .unwrap()
}

/// Whether `sig` over `payload` verifies under a composite method.
pub fn verifies(m: &cz_identity::VerificationMethod, payload: &Value, sig: &str) -> bool {
    match &m.key {
        cz_identity::PublicKey::Composite(k) => {
            cz_crypto::composite::verify(k, &serde_json::to_vec(payload).unwrap(), sig).is_ok()
        }
        cz_identity::PublicKey::Ed25519(_) => false,
    }
}
