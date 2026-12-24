//! HTTPS URLs, the only kind the resolver fetches (identity-resolution "Resolution is the only
//! HTTPS exchange"): an `http://` URL is `ResolutionFailed { reason: "insecure-transport" }`, and
//! a URL with user information (credentials) is refused before any request.

use cz_identity::{IdentityError, resolution};

fn failed(reason: &'static str) -> IdentityError {
    IdentityError::ResolutionFailed { reason }
}

/// An absolute `https://` URL without user information or fragment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Url {
    url: String,
    /// The end of `https://authority`.
    origin_end: usize,
}

const HTTPS: &str = "https://";
const HTTP: &str = "http://";

fn has_prefix(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

impl Url {
    /// Parse an absolute URL; only `https` is accepted.
    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        if has_prefix(s, HTTP) {
            return Err(failed(resolution::INSECURE_TRANSPORT));
        }
        if !has_prefix(s, HTTPS) {
            return Err(failed(if s.contains("://") {
                resolution::INSECURE_TRANSPORT
            } else {
                resolution::BAD_URL
            }));
        }
        if s.len() > 8 * 1024
            || s.bytes()
                .any(|b| b.is_ascii_control() || b == b' ' || !b.is_ascii())
            || s.contains('#')
        {
            return Err(failed(resolution::BAD_URL));
        }
        let rest = s.get(HTTPS.len()..).unwrap_or_default();
        let authority_len = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = rest.get(..authority_len).unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        {
            return Err(failed(resolution::BAD_URL));
        }
        let mut url = String::from(HTTPS);
        url.push_str(&authority.to_ascii_lowercase());
        let origin_end = url.len();
        let path = rest.get(authority_len..).unwrap_or_default();
        if path.is_empty() {
            url.push('/');
        } else {
            url.push_str(path);
        }
        Ok(Self { url, origin_end })
    }

    /// The URL a `Location` header names, relative to this one: absolute (`https://…`, refused
    /// when `http://…`), scheme-relative (`//host/…`) or absolute-path (`/…`).
    pub fn join(&self, location: &str) -> Result<Self, IdentityError> {
        if let Some(rest) = location.strip_prefix("//") {
            Self::parse(&format!("{HTTPS}{rest}"))
        } else if location.starts_with('/') {
            Self::parse(&format!("{}{location}", self.origin()))
        } else {
            Self::parse(location)
        }
    }

    /// `https://host[:port]`.
    pub fn origin(&self) -> &str {
        self.url.get(..self.origin_end).unwrap_or_default()
    }

    /// The host and port, lowercase.
    pub fn authority(&self) -> &str {
        self.url
            .get(HTTPS.len()..self.origin_end)
            .unwrap_or_default()
    }

    pub fn as_str(&self) -> &str {
        &self.url
    }
}

impl core::fmt::Display for Url {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.url)
    }
}
