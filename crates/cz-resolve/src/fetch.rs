//! The fetcher the resolver goes through (design D2): one operation, an HTTPS GET of a URL with a
//! byte limit and a time limit. It has no method, header, body or credential parameter, so a
//! request can only be the GET the resolver derives from a DID. Tests and wasm32 hosts inject
//! their own; native hosts use [`crate::HttpsFetch`].

use crate::Url;
use cz_identity::{IdentityError, resolution};
use std::io::Read;
use std::time::Duration;

/// Why one GET failed. Redirects are not followed by the fetcher: the resolver follows them, so
/// every hop is checked to be HTTPS.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// HTTP 404 or 410.
    #[error("not found")]
    NotFound,
    /// A 3xx answer with this `Location`.
    #[error("redirect to {location}")]
    Redirect { location: String },
    /// Any other non-success status.
    #[error("HTTP status {0}")]
    Status(u16),
    /// The body is longer than the limit; reading stopped at the limit.
    #[error("response larger than the limit")]
    TooLarge,
    /// The request did not finish within the time limit.
    #[error("timed out")]
    Timeout,
    /// TLS handshake or certificate validation failed.
    #[error("TLS failure")]
    Tls,
    /// The connection could not be made or broke.
    #[error("transport failure")]
    Transport,
}

impl FetchError {
    /// The typed resolution error of a fetch failure (a redirect is the resolver's to follow and
    /// maps to `too-many-redirects` only when it gives up).
    // @tg: implements:: [[openspec:identity-resolution#Resolution failures are typed and bounded]]
    pub fn into_identity(self) -> IdentityError {
        match self {
            FetchError::NotFound => IdentityError::NotFound,
            FetchError::TooLarge => IdentityError::DocumentTooLarge,
            FetchError::Timeout => IdentityError::Timeout,
            FetchError::Redirect { .. } => IdentityError::ResolutionFailed {
                reason: resolution::TOO_MANY_REDIRECTS,
            },
            FetchError::Status(_) => IdentityError::ResolutionFailed {
                reason: resolution::HTTP_STATUS,
            },
            FetchError::Tls => IdentityError::ResolutionFailed {
                reason: resolution::TLS,
            },
            FetchError::Transport => IdentityError::ResolutionFailed {
                reason: resolution::TRANSPORT,
            },
        }
    }
}

/// An HTTPS GET with bounds: the only network operation of the resolver.
// @tg: implements:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange]]
pub trait Fetch {
    /// GET `url` and return its body, reading at most `limit` bytes (more is `TooLarge`) and
    /// failing with `Timeout` once `timeout` has passed since the request started. No request
    /// body, no cookies, no `Authorization`, no redirects followed.
    ///
    /// # Errors
    ///
    /// A [`FetchError`].
    fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError>;
}

impl<F: Fetch + ?Sized> Fetch for &F {
    fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError> {
        (**self).get(url, limit, timeout)
    }
}

/// Read a response body with both bounds: stop with `TooLarge` as soon as more than `limit`
/// bytes arrived (never buffering beyond `limit` plus one read), and with `Timeout` once
/// `elapsed()` reaches `timeout` (checked after every read, so a host that sends one byte per
/// second fails after `timeout`, however long its body).
///
/// # Errors
///
/// `TooLarge`, `Timeout`, or `Transport` for a read error (`Timeout` when it timed out).
// @tg: implements:: [[openspec:identity-resolution#Resolution failures are typed and bounded]] {note: "size and time bounds of one fetch"}
pub fn read_bounded<R: Read>(
    mut reader: R,
    limit: usize,
    timeout: Duration,
    elapsed: impl Fn() -> Duration,
) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if elapsed() >= timeout {
            return Err(FetchError::Timeout);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(FetchError::Timeout);
            }
            Err(_) => return Err(FetchError::Transport),
        };
        if out.len().saturating_add(n) > limit {
            return Err(FetchError::TooLarge);
        }
        out.extend_from_slice(buf.get(..n).unwrap_or_default());
        if elapsed() >= timeout {
            return Err(FetchError::Timeout);
        }
    }
}
