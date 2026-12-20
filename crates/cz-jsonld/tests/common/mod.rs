//! Helpers shared by the cz-jsonld integration tests.
#![allow(dead_code)] // each test file uses part of it

use cz_jsonld::{BUILTIN_CONTEXTS, ContextStore, PinManifest, sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// A store in memory: URL → bytes, plus whatever hash it claims (never consulted by cz-jsonld).
#[derive(Default, Clone)]
pub struct MapStore {
    pub docs: BTreeMap<String, Vec<u8>>,
    pub claimed_hashes: BTreeMap<String, [u8; 32]>,
}

impl MapStore {
    /// The built-in contexts plus the W3C examples context.
    pub fn with_examples() -> Self {
        let mut s = MapStore::default();
        for (url, bytes, _) in BUILTIN_CONTEXTS {
            s.put(url, bytes);
        }
        s.put(EXAMPLES, EXAMPLES_BYTES);
        s
    }

    /// Store bytes and record the store's own claimed hash for them.
    pub fn put(&mut self, url: &str, bytes: &[u8]) {
        self.docs.insert(url.to_owned(), bytes.to_vec());
        self.claimed_hashes.insert(url.to_owned(), sha256(bytes));
    }
}

impl ContextStore for MapStore {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>> {
        self.docs.get(url).map(|d| Cow::Borrowed(d.as_slice()))
    }
}

pub const EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";
pub const EXAMPLES_BYTES: &[u8] =
    include_bytes!("../vectors/contexts/credentials-examples-v2.jsonld");

/// The built-in pins plus the examples context's.
pub fn pins_with_examples() -> PinManifest {
    PinManifest::builtin().with(EXAMPLES, sha256(EXAMPLES_BYTES))
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
