//! `did:web` identifiers (node VIDs, design D1): the domain, an optional `%3A`-encoded port and
//! path segments, and the HTTPS URL of the document they name (`/.well-known/did.json` without a
//! path, `…/did.json` with one).

use crate::IdentityError;
use alloc::string::String;
use alloc::vec::Vec;

const PREFIX: &str = "did:web:";

fn bad(reason: &'static str) -> IdentityError {
    IdentityError::DidInvalid { reason }
}

/// A parsed, validated `did:web` DID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDid {
    did: String,
    host: String,
    port: Option<u16>,
    path: Vec<String>,
}

fn is_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_segment(s: &str) -> bool {
    let b = s.as_bytes();
    if s.is_empty() || s == "." || s == ".." {
        return false;
    }
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            // A percent-encoded octet: two hex digits that do not encode '/', '.' or a control.
            let hex = b.get(i + 1..i + 3).unwrap_or_default();
            if hex.len() != 2 || !hex.iter().all(u8::is_ascii_hexdigit) {
                return false;
            }
            i += 3;
        } else if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            i += 1;
        } else {
            return false;
        }
    }
    !s.to_ascii_lowercase().contains("%2f") && !s.to_ascii_lowercase().contains("%2e")
}

impl WebDid {
    /// Parse a bare `did:web` DID: a lowercase LDH domain (no IP literal, at most 253 bytes),
    /// optionally `%3A` and a port, then `:`-separated path segments of unreserved characters
    /// and percent-encoded octets (never `.`, `..` or an encoded `/` or `.`).
    pub fn parse(did: &str) -> Result<Self, IdentityError> {
        let msi = did.strip_prefix(PREFIX).ok_or(bad("not did:web"))?;
        if msi.contains(['/', '?', '#']) {
            return Err(bad("did:web with a path, query or fragment"));
        }
        let mut segments = msi.split(':');
        let domain = segments.next().ok_or(bad("domain"))?;
        let (host, port) = match domain.split_once("%3A") {
            Some((h, p)) => {
                if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad("port"));
                }
                let port: u16 = p.parse().map_err(|_| bad("port"))?;
                if port == 0 {
                    return Err(bad("port"));
                }
                (h, Some(port))
            }
            None => (domain, None),
        };
        if host.is_empty() || host.len() > 253 || !host.contains('.') {
            return Err(bad("domain"));
        }
        if !host.split('.').all(is_label) {
            return Err(bad("domain"));
        }
        if host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(bad("domain is an IP address"));
        }
        let mut path = Vec::new();
        for seg in segments {
            if !is_segment(seg) {
                return Err(bad("path"));
            }
            path.push(String::from(seg));
        }
        Ok(Self {
            did: String::from(did),
            host: String::from(host),
            port,
            path,
        })
    }

    /// The DID as written.
    pub fn as_str(&self) -> &str {
        &self.did
    }

    /// The domain name.
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The URL of the DID document: `https://host[:port]/.well-known/did.json`, or
    /// `https://host[:port]/a/b/did.json` for `did:web:host:a:b`.
    pub fn document_url(&self) -> String {
        let mut url = String::from("https://");
        url.push_str(&self.host);
        if let Some(p) = self.port {
            url.push(':');
            url.push_str(&alloc::format!("{p}"));
        }
        if self.path.is_empty() {
            url.push_str("/.well-known");
        }
        for seg in &self.path {
            url.push('/');
            url.push_str(seg);
        }
        url.push_str("/did.json");
        url
    }
}
