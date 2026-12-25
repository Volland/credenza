//! The resolver (design D2, D4): DIDs by role, `did:peer:2` locally, `did:webvh` logs and
//! `did:web` documents over [`Fetch`], with a cache whose TTL and stale limit run on node time.

use crate::Url;
use crate::fetch::{Fetch, FetchError};
use crate::refusal::Refusal;
use cz_identity::{
    DidMethod, IdentityError, Limits, Role, Timestamp, VerificationMethod, VerifiedLog,
    VerifyOptions, WebDid, WebvhDid, WebvhLog, check_extends, check_role, document_method,
    method_at, peer_document, reason, resolution, version_at,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

/// Resolver bounds and cache times (identity-resolution defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverConfig {
    /// How long a resolution is reused, in node-time milliseconds (default 300000).
    pub ttl_ms: i64,
    /// How long after the last successful resolution stored versions stand in for an unreachable
    /// host, in node-time milliseconds (default 86400000).
    pub stale_limit_ms: i64,
    /// The largest document or log fetched, in bytes (default 1 MiB).
    pub max_bytes: usize,
    /// The time bound of one fetch (default 10 s).
    pub timeout: Duration,
    /// How many redirects one resolution follows (default 3), each checked to be HTTPS.
    pub max_redirects: usize,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            ttl_ms: 300_000,
            stale_limit_ms: 86_400_000,
            max_bytes: Limits::MAX_LOG_BYTES,
            timeout: Duration::from_secs(10),
            max_redirects: 3,
        }
    }
}

/// What a DID resolved to.
#[derive(Debug, Clone, PartialEq)]
pub enum Resolved {
    /// A verified `did:webvh` log, with every version's valid time.
    Webvh(VerifiedLog),
    /// A `did:web` document (no history: the document as last fetched).
    Web(Value),
    /// A `did:peer:2` document, from the identifier.
    Peer(Value),
}

impl Resolved {
    /// The current document: the latest version unless the DID is deactivated.
    pub fn document(&self) -> Option<&Value> {
        match self {
            Resolved::Webvh(log) => log
                .latest()
                .filter(|v| !v.deactivated())
                .map(|v| &v.document),
            Resolved::Web(d) | Resolved::Peer(d) => Some(d),
        }
    }

    /// The document in force at `at` (for `did:web` and `did:peer:2`, the one document).
    pub fn document_at(&self, at: Timestamp) -> Option<&Value> {
        match self {
            Resolved::Webvh(log) => version_at(log, at)
                .filter(|v| !v.deactivated())
                .map(|v| &v.document),
            Resolved::Web(d) | Resolved::Peer(d) => Some(d),
        }
    }

    /// The verification method `vm` valid at `at`, else `KeyNotValidAtTime`.
    ///
    /// # Errors
    ///
    /// `KeyNotValidAtTime`.
    pub fn method_at(&self, vm: &str, at: Timestamp) -> Result<VerificationMethod, IdentityError> {
        match self {
            Resolved::Webvh(log) => method_at(log, at, vm),
            Resolved::Web(d) | Resolved::Peer(d) => {
                document_method(d, vm).ok_or(IdentityError::KeyNotValidAtTime)
            }
        }
    }

    /// The verified log of a `did:webvh`.
    pub fn log(&self) -> Option<&VerifiedLog> {
        match self {
            Resolved::Webvh(log) => Some(log),
            _ => None,
        }
    }
}

/// The result of [`Resolver::resolve`].
#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    pub did: String,
    pub method: DidMethod,
    pub resolved: Resolved,
    /// Served from the cache, without a request.
    pub from_cache: bool,
    /// Served from stored versions because the host could not be reached after the TTL.
    pub stale: bool,
    /// Log entries this resolution added to what was known (to store under `credenza:dids`).
    pub new_versions: usize,
    /// The first time this resolver saw the DID (a `did:peer:2` is stored on first use).
    pub first_use: bool,
}

struct Entry {
    method: DidMethod,
    resolved: Resolved,
    /// Node time of the last successful fetch.
    last_success: i64,
}

struct Known {
    method: DidMethod,
    resolved: Resolved,
    last_success: i64,
}

/// Node time (epoch milliseconds) as a timestamp.
pub fn timestamp(ms: i64) -> Timestamp {
    let secs = ms.div_euclid(1000);
    let nanos = u32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0);
    Timestamp::from_unix(secs, nanos).unwrap_or(Timestamp::from_unix_secs(secs))
}

/// Whether a failure means the host is unavailable (stored versions may stand in) rather than
/// that what it served is wrong.
fn unavailable(e: &IdentityError) -> bool {
    matches!(
        e,
        IdentityError::Timeout
            | IdentityError::ResolutionFailed {
                reason: resolution::TRANSPORT | resolution::TLS | resolution::HTTP_STATUS
            }
    )
}

/// DID resolution with a node-time cache. Every request goes through `F`.
pub struct Resolver<F> {
    fetch: F,
    config: ResolverConfig,
    cache: Mutex<BTreeMap<String, Entry>>,
}

impl<F: Fetch> Resolver<F> {
    pub fn new(fetch: F, config: ResolverConfig) -> Self {
        Self {
            fetch,
            config,
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn config(&self) -> &ResolverConfig {
        &self.config
    }

    pub fn fetcher(&self) -> &F {
        &self.fetch
    }

    /// The same resolver (configuration and cache) over another fetcher: for a host that lends
    /// its fetch only for the length of one call, as a binding's callback object does.
    pub fn with_fetch<G: Fetch>(self, fetch: G) -> Resolver<G> {
        Resolver {
            fetch,
            config: self.config,
            cache: Mutex::new(
                self.cache
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
        }
    }

    /// GET `url`, following redirects (each must be HTTPS) up to the configured number.
    fn get(&self, url: Url) -> Result<Vec<u8>, IdentityError> {
        let mut url = url;
        for _ in 0..=self.config.max_redirects {
            match self
                .fetch
                .get(&url, self.config.max_bytes, self.config.timeout)
            {
                Ok(body) => return Ok(body),
                Err(FetchError::Redirect { location }) => url = url.join(&location)?,
                Err(e) => return Err(e.into_identity()),
            }
        }
        Err(IdentityError::ResolutionFailed {
            reason: resolution::TOO_MANY_REDIRECTS,
        })
    }

    fn fetch_webvh(&self, did: &str, now: i64) -> Result<VerifiedLog, IdentityError> {
        let parsed = WebvhDid::parse(did)?;
        let log = self.get(Url::parse(&parsed.log_url())?)?;
        let ts = timestamp(now);
        let opts = VerifyOptions {
            now: ts,
            witness_proofs: None,
            did: Some(did),
        };
        match WebvhLog::verify(&log, &opts) {
            // The witness file is fetched only for a log that requires witnesses.
            Err(IdentityError::LogInvalid {
                reason: reason::WITNESS,
                ..
            }) => {
                let witness = self.get(Url::parse(&parsed.witness_url())?)?;
                WebvhLog::verify(
                    &log,
                    &VerifyOptions {
                        witness_proofs: Some(&witness),
                        ..opts
                    },
                )
            }
            other => other,
        }
    }

    fn fetch_web(&self, did: &str) -> Result<Value, IdentityError> {
        let parsed = WebDid::parse(did)?;
        let body = self.get(Url::parse(&parsed.document_url())?)?;
        let doc: Value =
            serde_json::from_slice(&body).map_err(|_| IdentityError::ResolutionFailed {
                reason: resolution::DOCUMENT_JSON,
            })?;
        if !doc.is_object() {
            return Err(IdentityError::ResolutionFailed {
                reason: resolution::DOCUMENT_JSON,
            });
        }
        if doc.get("id").and_then(Value::as_str) != Some(did) {
            return Err(IdentityError::ResolutionFailed {
                reason: resolution::DID_MISMATCH,
            });
        }
        Ok(doc)
    }

    /// Resolve `did` for `role` at node time `now` (epoch ms).
    ///
    /// - The method must be allowed for the role (`UnsupportedDidMethod`).
    /// - `did:peer:2` resolves from the identifier, with no request.
    /// - A resolution younger than the TTL is reused without a request.
    /// - Otherwise the log or document is fetched: a re-fetched log must extend the one known
    ///   (`LogForked`, and the known versions stay in force).
    /// - When the host cannot be reached after the TTL, the known versions are used while the last
    ///   successful resolution is younger than the stale limit; otherwise the failure is returned.
    ///
    /// # Errors
    ///
    /// Any [`IdentityError`] of resolution.
    // @tg: implements:: [[openspec:identity-resolution#Resolution results expire by node time]]
    // @tg: implements:: [[openspec:identity-resolution#DID methods follow the role]] {note: "resolution by role"}
    pub fn resolve(&self, did: &str, role: Role, now: i64) -> Result<Resolution, IdentityError> {
        self.resolve_with(did, role, now, false)
    }

    /// [`Resolver::resolve`] past the TTL: the log or document is fetched even when the cached
    /// resolution is younger than the TTL (a relay answered that it no longer hosts the DID's
    /// owner). The stale fallback still applies when the host cannot be reached, and a
    /// `did:peer:2` still resolves from the identifier.
    ///
    /// # Errors
    ///
    /// Any [`IdentityError`] of resolution.
    pub fn refresh(&self, did: &str, role: Role, now: i64) -> Result<Resolution, IdentityError> {
        self.resolve_with(did, role, now, true)
    }

    fn resolve_with(
        &self,
        did: &str,
        role: Role,
        now: i64,
        refresh: bool,
    ) -> Result<Resolution, IdentityError> {
        let method = check_role(did, role)?;
        // The lock is not held across a fetch.
        let known = self.lock().get(did).map(|e| Known {
            method: e.method,
            resolved: e.resolved.clone(),
            last_success: e.last_success,
        });
        let hit = |k: &Known, stale: bool| Resolution {
            did: did.to_string(),
            method: k.method,
            resolved: k.resolved.clone(),
            from_cache: true,
            stale,
            new_versions: 0,
            first_use: false,
        };
        if let Some(k) = &known {
            let fresh = now.saturating_sub(k.last_success) < self.config.ttl_ms;
            if k.method == DidMethod::Peer2 || (fresh && !refresh) {
                return Ok(hit(k, false));
            }
        }
        let fetched = match method {
            DidMethod::Peer2 => peer_document(did).map(Resolved::Peer),
            DidMethod::Webvh => self.fetch_webvh(did, now).map(Resolved::Webvh),
            DidMethod::Web => self.fetch_web(did).map(Resolved::Web),
        };
        let resolved = match fetched {
            Ok(r) => r,
            Err(e) => {
                if let Some(k) = &known
                    && unavailable(&e)
                    && now.saturating_sub(k.last_success) < self.config.stale_limit_ms
                {
                    return Ok(hit(k, true));
                }
                return Err(e);
            }
        };
        let new_versions = match (known.as_ref().map(|k| &k.resolved), &resolved) {
            (Some(Resolved::Webvh(stored)), Resolved::Webvh(fresh)) => {
                check_extends(stored, fresh)?
            }
            (None, Resolved::Webvh(fresh)) => fresh.versions().len(),
            _ => 0,
        };
        self.lock().insert(
            did.to_string(),
            Entry {
                method,
                resolved: resolved.clone(),
                last_success: now,
            },
        );
        Ok(Resolution {
            did: did.to_string(),
            method,
            resolved,
            from_cache: false,
            stale: false,
            new_versions,
            first_use: known.is_none(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Entry>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Resolve the sender of a TSP message: any failure refuses the message at stage `envelope`
    /// with rule `sender-unresolvable`.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] carrying the resolution error.
    // @tg: implements:: [[openspec:identity-resolution#Resolution results expire by node time]] {note: "sender-unresolvable"}
    pub fn resolve_sender(&self, did: &str, role: Role, now: i64) -> Result<Resolution, Refusal> {
        self.resolve(did, role, now)
            .map_err(Refusal::sender_unresolvable)
    }

    /// Seed the cache with versions the owner store already holds (a log imported in M1, or
    /// read back from `credenza:dids`), as resolved at node time `at`.
    pub fn seed(&self, did: &str, method: DidMethod, resolved: Resolved, at: i64) {
        self.lock().insert(
            did.to_string(),
            Entry {
                method,
                resolved,
                last_success: at,
            },
        );
    }
}
