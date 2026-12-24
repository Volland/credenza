//! The native HTTPS fetcher (m2-tsp-identity task 1.3): `ureq` 3 over `rustls` with the `ring`
//! provider, validating certificates against the operating system's root store.
//!
//! - GET only: [`build_request`] makes the one request shape, with no body and no `Authorization`
//!   or `Cookie` header (`ureq` is built without its cookie store);
//! - TLS validated: `https_only`, verification never disabled, roots from the OS store;
//! - no redirects followed (the resolver follows them and checks each hop is HTTPS), no proxy
//!   from the environment (a proxy URL could carry credentials);
//! - bounded: `timeout_global` covers DNS to the last body byte, and [`read_bounded`] stops at the
//!   byte limit and re-checks the time limit after every read.

use crate::Url;
use crate::fetch::{Fetch, FetchError, read_bounded};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

/// The `User-Agent` of resolution requests: generic, the same for every owner.
pub const USER_AGENT: &str = "credenza-resolve";
/// The `Accept` of resolution requests (`did.json` and `did.jsonl`).
pub const ACCEPT: &str = "application/did+json, application/jsonl, application/json";

/// The fetcher for native hosts.
pub struct HttpsFetch {
    agent: ureq::Agent,
}

impl core::fmt::Debug for HttpsFetch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HttpsFetch")
    }
}

/// The resolver's only request: `GET url` with no body. `ureq` adds `Host`, the fixed
/// [`USER_AGENT`] and [`ACCEPT`]; nothing else.
///
/// # Errors
///
/// `Transport` when `http` refuses the URL.
pub fn build_request(url: &Url) -> Result<http::Request<()>, FetchError> {
    http::Request::get(url.as_str())
        .body(())
        .map_err(|_| FetchError::Transport)
}

impl HttpsFetch {
    /// A fetcher trusting the operating system's root certificates.
    ///
    /// # Errors
    ///
    /// `Tls` when the OS store yields no certificate.
    pub fn new() -> Result<Self, FetchError> {
        let found = rustls_native_certs::load_native_certs();
        let roots: Vec<Certificate<'static>> = found
            .certs
            .iter()
            .map(|c| Certificate::from_der(c.as_ref()).to_owned())
            .collect();
        if roots.is_empty() {
            return Err(FetchError::Tls);
        }
        Ok(Self::with_roots(roots))
    }

    /// A fetcher trusting exactly `roots` (DER certificates).
    pub fn with_roots(roots: Vec<Certificate<'static>>) -> Self {
        // rustls 0.23.48 deprecates the ring provider for lacking post-quantum key exchange. It is
        // kept deliberately: the only alternative provider, aws-lc-rs, carries the OpenSSL license
        // (outside deny.toml's allowlist). A post-quantum key exchange protects confidentiality
        // against later decryption, and what this client fetches is public; authentication (the
        // certificate check of a did:web host, the entry proofs of a did:webvh log) happens at
        // fetch time and does not depend on it.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .disable_verification(false)
            .build();
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .save_redirect_history(false)
            .user_agent(USER_AGENT)
            .accept(ACCEPT)
            .accept_encoding("identity")
            .tls_config(tls)
            .build()
            .new_agent();
        Self { agent }
    }

    /// The agent's configuration, for the request-surface tests.
    pub fn config(&self) -> &ureq::config::Config {
        self.agent.config()
    }
}

fn map_error(e: &ureq::Error) -> FetchError {
    match e {
        ureq::Error::Timeout(_) => FetchError::Timeout,
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => FetchError::Tls,
        ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge,
        ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => FetchError::Timeout,
        _ => FetchError::Transport,
    }
}

// @tg: implements:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange]] {note: "native client"}
impl Fetch for HttpsFetch {
    fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError> {
        let started = Instant::now();
        let request = self
            .agent
            .configure_request(build_request(url)?)
            .timeout_global(Some(timeout))
            .build();
        let response = self.agent.run(request).map_err(|e| map_error(&e))?;
        match response.status().as_u16() {
            200 => {}
            404 | 410 => return Err(FetchError::NotFound),
            301 | 302 | 303 | 307 | 308 => {
                let location = response
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(FetchError::Status(response.status().as_u16()))?;
                return Err(FetchError::Redirect {
                    location: location.to_string(),
                });
            }
            s => return Err(FetchError::Status(s)),
        }
        let body = response.into_body().into_reader();
        read_bounded(body, limit, timeout, || started.elapsed())
    }
}
