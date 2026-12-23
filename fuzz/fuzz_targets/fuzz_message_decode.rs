//! Signed-message decoding never panics on untrusted bytes, and a message it accepts decodes
//! again to the same record id from a re-serialization of its own parts (m1-storage-ingest task
//! 5.1): the record id depends only on the signed message, never on its JSON spelling.
#![no_main]

use cz_ingest::{MAX_PATH_SEGMENTS, decode_message, signed_form};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(d) = decode_message(data) {
        assert!(!d.message.path.is_empty() && d.message.path.len() <= MAX_PATH_SEGMENTS);
        let message: serde_json::Value =
            serde_json::from_slice(&d.message_jcs).expect("JCS is JSON");
        let again = decode_message(&signed_form(&message, &d.author_sig, d.data.as_deref()))
            .expect("re-decoding");
        assert_eq!(again.signed_cid, d.signed_cid);
        assert_eq!(again.message_jcs, d.message_jcs);
    }
});
