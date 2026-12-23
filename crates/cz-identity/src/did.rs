//! `did:webvh` identifiers: the method-specific-identifier rules and the DID-to-HTTPS
//! transformation (spec "Method-Specific Identifier", "The DID to HTTPS Transformation").
//!
//! Domain processing percent-decodes once, lowercases, and turns non-ASCII labels into A-labels
//! with Punycode (RFC 3492). It does not carry the Unicode tables of full UTS #46 / IDNA2008
//! (NFC normalisation, CONTEXTJ/CONTEXTO and bidi rules); a non-ASCII label is accepted when every
//! character is alphanumeric. Raw Unicode is refused before that, by the DID Core ABNF.

use crate::error::IdentityError;
use alloc::string::String;
use alloc::vec::Vec;

const PREFIX: &str = "did:webvh:";
const SCID_LEN: usize = 46;
const MAX_LABEL: usize = 63;
const MAX_DOMAIN: usize = 253;

fn bad(reason: &'static str) -> IdentityError {
    IdentityError::DidInvalid { reason }
}

/// A parsed, validated `did:webvh` DID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebvhDid {
    did: String,
    scid: String,
    host: String,
    port: Option<u16>,
    /// Path segments, percent-decoded once.
    path: Vec<Vec<u8>>,
}

impl WebvhDid {
    /// Parse a bare DID: no DID URL path, query or fragment (a DID document `id`).
    pub fn parse(did: &str) -> Result<Self, IdentityError> {
        let msi = did.strip_prefix(PREFIX).ok_or(bad("not did:webvh"))?;
        let mut segments = msi.split(':');
        let scid = segments.next().ok_or(bad("scid"))?;
        if scid.len() != SCID_LEN || !scid.bytes().all(is_base58btc) {
            return Err(bad("scid"));
        }
        let domain = segments.next().ok_or(bad("domain"))?;
        check_idchars(domain)?;
        let (host, port) = parse_domain(domain)?;
        let mut path = Vec::new();
        for seg in segments {
            check_idchars(seg)?;
            path.push(parse_path_segment(seg)?);
        }
        Ok(Self {
            did: String::from(did),
            scid: String::from(scid),
            host,
            port,
            path,
        })
    }

    /// Parse a DID URL: the DID is everything before the first `/`, `?` or `#` (DID Core 3.2),
    /// which is returned beside it and never read as part of the SCID, domain or path.
    pub fn from_did_url(url: &str) -> Result<(Self, &str), IdentityError> {
        let cut = url.find(['/', '?', '#']).unwrap_or(url.len());
        let (did, rest) = url.split_at(cut);
        Ok((Self::parse(did)?, rest))
    }

    /// The DID as written.
    pub fn as_str(&self) -> &str {
        &self.did
    }

    /// The self-certifying identifier.
    pub fn scid(&self) -> &str {
        &self.scid
    }

    /// The host as an ASCII (A-label) lowercase domain name.
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The location the DID's files are served from, without a trailing slash:
    /// `https://host[:port][/path…]`. It is also the endpoint of the implicit `#files` service.
    pub fn base_url(&self) -> String {
        let mut url = String::from("https://");
        url.push_str(&self.host);
        if let Some(p) = self.port {
            url.push(':');
            push_decimal(&mut url, u32::from(p));
        }
        for seg in &self.path {
            url.push('/');
            percent_encode_into(&mut url, seg);
        }
        url
    }

    /// The URL of the DID log (`…/did.jsonl`, or `/.well-known/did.jsonl` without a path).
    pub fn log_url(&self) -> String {
        self.file_url("did.jsonl")
    }

    /// The URL of the witness proofs file, beside the log.
    pub fn witness_url(&self) -> String {
        self.file_url("did-witness.json")
    }

    fn file_url(&self, file: &str) -> String {
        let mut url = self.base_url();
        if self.path.is_empty() {
            url.push_str("/.well-known");
        }
        url.push('/');
        url.push_str(file);
        url
    }
}

fn push_decimal(out: &mut String, n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    let mut n = n;
    loop {
        i = i.saturating_sub(1);
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + u8::try_from(n % 10).unwrap_or(0);
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for &b in buf.get(i..).unwrap_or_default() {
        out.push(char::from(b));
    }
}

fn is_base58btc(b: u8) -> bool {
    matches!(b, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
}

/// DID Core `1*idchar`: ALPHA / DIGIT / "." / "-" / "_" / pct-encoded, non-empty.
fn check_idchars(seg: &str) -> Result<(), IdentityError> {
    if seg.is_empty() {
        return Err(bad("empty segment"));
    }
    let b = seg.as_bytes();
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let ok = b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
            if !ok {
                return Err(bad("percent-encoding"));
            }
            i += 3;
        } else if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_') {
            i += 1;
        } else {
            return Err(bad("character not allowed"));
        }
    }
    Ok(())
}

fn hex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// Percent-decode exactly once; the input has passed [`check_idchars`].
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hi = b.get(i + 1).copied().map(hex).unwrap_or(0);
            let lo = b.get(i + 2).copied().map(hex).unwrap_or(0);
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// RFC 3986 percent-encoding with uppercase hex: unreserved characters stay, all else is encoded.
fn percent_encode_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0')));
            out.push(char::from(*HEX.get(usize::from(b & 0xf)).unwrap_or(&b'0')));
        }
    }
}

/// `webvh-domain = encoded-domain-name [ "%3A" port ]`, then decode once, IDNA, and validate.
fn parse_domain(domain: &str) -> Result<(String, Option<u16>), IdentityError> {
    let lower = domain.to_ascii_lowercase();
    let (name, port) = match lower.find("%3a") {
        None => (domain, None),
        Some(at) => {
            let digits = lower.get(at + 3..).unwrap_or_default();
            if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(bad("port"));
            }
            let port: u32 = digits.parse().map_err(|_| bad("port"))?;
            let port = u16::try_from(port)
                .ok()
                .filter(|&p| p != 0)
                .ok_or(bad("port"))?;
            (domain.get(..at).unwrap_or_default(), Some(port))
        }
    };
    // encoded-domain-label = 1*( ALPHA / DIGIT / "-" / pct-encoded ), joined by ".".
    if name.split('.').count() < 2 {
        return Err(bad("domain needs two labels"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.bytes().any(|b| b == b'_') {
            return Err(bad("domain label"));
        }
    }
    let decoded = percent_decode(name);
    let decoded = core::str::from_utf8(&decoded).map_err(|_| bad("domain is not UTF-8"))?;
    let host = to_ascii_domain(decoded)?;
    if host.len() > MAX_DOMAIN {
        return Err(bad("domain too long"));
    }
    if looks_like_ip(&host) {
        return Err(bad("ip address"));
    }
    Ok((host, port))
}

/// Lowercase each label and give non-ASCII labels their A-label (`xn--` + Punycode).
fn to_ascii_domain(decoded: &str) -> Result<String, IdentityError> {
    let mut out = String::with_capacity(decoded.len());
    for (i, label) in decoded.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        let chars: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
        if chars.is_empty() {
            return Err(bad("empty domain label"));
        }
        let ascii = if chars.iter().all(char::is_ascii) {
            if !chars.iter().all(|c| c.is_ascii_alphanumeric() || *c == '-') {
                return Err(bad("domain label"));
            }
            chars.iter().collect::<String>()
        } else {
            if !chars.iter().all(|c| c.is_alphanumeric() || *c == '-') {
                return Err(bad("domain label"));
            }
            let mut a = String::from("xn--");
            a.push_str(&crate::idna::punycode_encode(&chars).ok_or(bad("punycode"))?);
            a
        };
        if ascii.starts_with('-') || ascii.ends_with('-') || ascii.len() > MAX_LABEL {
            return Err(bad("domain label"));
        }
        out.push_str(&ascii);
    }
    Ok(out)
}

/// A host the WHATWG URL parser would read as an IPv4 address: the last label is a number
/// (decimal, or `0x` hex). IPv6 literals need `[`, which no label admits.
fn looks_like_ip(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    let decimal = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hexa = last
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    decimal || hexa
}

/// Decode a path segment once and apply the decoded-value rules.
fn parse_path_segment(seg: &str) -> Result<Vec<u8>, IdentityError> {
    let decoded = percent_decode(seg);
    if decoded.is_empty() || decoded == b"." || decoded == b".." {
        return Err(bad("path segment"));
    }
    if decoded.iter().any(|&b| matches!(b, b'/' | b'\\' | 0)) {
        return Err(bad("path segment"));
    }
    let edge_ws = match core::str::from_utf8(&decoded) {
        Ok(s) => s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace),
        Err(_) => {
            decoded.first().is_some_and(u8::is_ascii_whitespace)
                || decoded.last().is_some_and(u8::is_ascii_whitespace)
        }
    };
    if edge_ws {
        return Err(bad("path segment"));
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCID: &str = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ";

    fn url(msi: &str) -> Result<String, IdentityError> {
        WebvhDid::parse(&alloc::format!("did:webvh:{SCID}:{msi}")).map(|d| d.log_url())
    }

    #[test]
    fn https_transformation_examples() {
        assert_eq!(
            url("example.com").unwrap(),
            "https://example.com/.well-known/did.jsonl"
        );
        assert_eq!(
            url("example.com%3A3000:dids:issuer").unwrap(),
            "https://example.com:3000/dids/issuer/did.jsonl"
        );
        assert_eq!(
            url("example.com%3a3000").unwrap(),
            "https://example.com:3000/.well-known/did.jsonl"
        );
        assert_eq!(
            url("jp%E7%B4%8D%E8%B1%86.%E4%BE%8B.jp:%E7%94%A8%E6%88%B7").unwrap(),
            "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl"
        );
        let d = WebvhDid::parse(&alloc::format!("did:webvh:{SCID}:example.com")).unwrap();
        assert_eq!(
            d.witness_url(),
            "https://example.com/.well-known/did-witness.json"
        );
        assert_eq!(d.base_url(), "https://example.com");
    }

    #[test]
    fn refusals() {
        for msi in [
            "example.com%3A0",
            "example.com%3A65536",
            "example.com%3A80%3A80",
            "example.com%3A",
            "example%3A1.com",
            "localhost",
            "example..com",
            "-a.example.com",
            "a_b.example.com",
            "1.2.3.4",
            "example.0x7f",
            "example.com:",
            "example.com::a",
            "example.com:%2e",
            "example.com:%20a",
            "example.com:a%00",
            "example.com:a%5Cb",
            "ex%ample.com",
            "ex%FFample.com",
        ] {
            assert!(url(msi).is_err(), "{msi}");
        }
        assert!(WebvhDid::parse("did:webvh:short:example.com").is_err());
        assert!(WebvhDid::parse("did:web:example.com").is_err());
        assert!(WebvhDid::parse(&alloc::format!("did:webvh:{SCID}:example.com#k")).is_err());
    }
}
