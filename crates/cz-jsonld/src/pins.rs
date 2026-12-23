//! Context store and pin manifest (design D1): the store holds bytes only, the manifest holds the
//! SHA-256 of each context's raw bytes, and expansion trusts a context only when the two agree.

use sha2_010::{Digest as _, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Where context documents come from. Bytes only: a store's own notion of a hash is never
/// consulted. Borrowed for compiled-in or in-memory stores, owned for host callbacks (bindings).
pub trait ContextStore {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>>;
}

/// SHA-256 of raw bytes.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The contexts compiled into the crate: URL, bytes, SHA-256 of the bytes.
pub const BUILTIN_CONTEXTS: &[(&str, &[u8], [u8; 32])] = &[
    (
        "https://www.w3.org/ns/credentials/v2",
        include_bytes!("../contexts/credentials-v2.jsonld"),
        hex32("59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734"),
    ),
    (
        "https://w3id.org/security/data-integrity/v2",
        include_bytes!("../contexts/data-integrity-v2.jsonld"),
        hex32("67f21e6e33a6c14e5ccfd2fc7865f7474fb71a04af7e94136cb399dfac8ae8f4"),
    ),
    // Policy documents (m1-protocols-grants-policy design D23, D27): a URN, never fetched.
    (
        "urn:credenza:context:policy:v1",
        include_bytes!("../contexts/policy-v1.jsonld"),
        hex32("33fc8d45b796c234581b38589da46b3e5d98b5e1a76bd9974533304f4064a2a7"),
    ),
    // The grant credential context (m1-protocols-grants-policy D14, D27): a URN, never fetched.
    (
        "urn:credenza:context:grants:v1",
        include_bytes!("../contexts/grants-v1.jsonld"),
        hex32("74619563316d1f843db96e8a704042a1422b31257319e468ee50142425068176"),
    ),
    // The protocol-document context (m1-protocols-grants-policy design D27): built in, never
    // fetched; a new version is a new URN with a new pin.
    (
        PROTOCOL_CONTEXT_V1,
        include_bytes!("../contexts/protocol-v1.jsonld"),
        hex32("598a2374db284f37f2f501d3beed770f4a63dea1f327ac0f18a1e37f50fad9a6"),
    ),
];

/// The context of protocol documents (`protocol-definitions`).
pub const PROTOCOL_CONTEXT_V1: &str = "urn:credenza:context:protocol:v1";

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0xff,
    }
}

/// 64 lowercase hex digits to 32 bytes, at compile time (a bad digit fails the build).
// Only evaluated in constants: an out-of-range index is a compile error, never a runtime panic.
#[allow(clippy::indexing_slicing)]
const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64, "pin must be 64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let (hi, lo) = (nibble(b[2 * i]), nibble(b[2 * i + 1]));
        assert!(hi < 16 && lo < 16, "pin must be lowercase hex");
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

/// URL → SHA-256 of the context's raw bytes. Held apart from any [`ContextStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinManifest {
    pins: BTreeMap<String, [u8; 32]>,
}

impl PinManifest {
    /// The pins of [`BUILTIN_CONTEXTS`].
    pub fn builtin() -> Self {
        let mut m = Self::default();
        for (url, _, hash) in BUILTIN_CONTEXTS {
            m.pins.insert((*url).to_owned(), *hash);
        }
        m
    }

    /// Add or replace a pin (a caller's manifest, e.g. one signed by the owner in M1).
    #[must_use]
    pub fn with(mut self, url: &str, sha256: [u8; 32]) -> Self {
        self.pins.insert(url.to_owned(), sha256);
        self
    }

    pub fn get(&self, url: &str) -> Option<&[u8; 32]> {
        self.pins.get(url)
    }
}

/// The compiled-in contexts as a store.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuiltinStore;

impl ContextStore for BuiltinStore {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>> {
        BUILTIN_CONTEXTS
            .iter()
            .find(|(u, _, _)| *u == url)
            .map(|(_, bytes, _)| Cow::Borrowed(*bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every built-in context's bytes hash to its pin, and every URL is built in once.
    #[test]
    fn builtin_pins() {
        let mut urls = std::collections::BTreeSet::new();
        for (url, bytes, pin) in BUILTIN_CONTEXTS {
            assert_eq!(&sha256(bytes), pin, "{url} does not hash to its pin");
            assert!(urls.insert(*url), "{url} is built in twice");
            assert_eq!(PinManifest::builtin().get(url), Some(pin), "{url}");
            assert_eq!(BuiltinStore.get(url).as_deref(), Some(*bytes), "{url}");
        }
        assert!(urls.contains(PROTOCOL_CONTEXT_V1));
    }
}
