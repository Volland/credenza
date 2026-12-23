//! Protocol-document parsing never panics on untrusted bytes, and a document it accepts validates,
//! compiles and hashes without panicking, the same way from a re-serialization of itself
//! (m1-protocols-grants-policy task 2.3): identity and compiled form depend only on the JSON value.
#![no_main]

use cz_protocol::{compile, parse_protocol_doc, protocol_hash, validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(doc) = parse_protocol_doc(data) {
        let _ = validate(&doc);
        let compiled = compile(&doc);
        let hash = protocol_hash(&doc.value);
        let again = parse_protocol_doc(&serde_json::to_vec(&doc.value).expect("re-serializing"))
            .expect("re-parsing an accepted document");
        assert_eq!(compile(&again), compiled);
        assert_eq!(protocol_hash(&again.value), hash);
    }
});
