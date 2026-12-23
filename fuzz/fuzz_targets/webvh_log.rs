//! did:webvh log verification never panics on untrusted bytes, and a log it accepts is
//! re-verified identically from its own serialization (m1-storage-ingest task 4.5). The same
//! input also goes through the DID-string parser and, split at the first 0xff byte, serves as a
//! log plus a witness file.
#![no_main]

use cz_identity::{Timestamp, VerifyOptions, WebvhDid, WebvhLog, check_extends};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let now = Timestamp::from_unix_secs(1_800_000_000);
    let (log, witness) = match data.iter().position(|&b| b == 0xff) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    };
    let opts = VerifyOptions {
        now,
        witness_proofs: witness,
        did: None,
    };
    if let Ok(v) = WebvhLog::verify(log, &opts) {
        let again = WebvhLog::verify(&v.to_jsonl(), &opts).expect("re-verification");
        assert_eq!(check_extends(&v, &again), Ok(0));
        let _ = cz_identity::key_at(&v, now);
        for i in 0..v.versions().len() {
            let _ = v.metadata(i);
            let _ = v.versions()[i].resolved_document();
        }
    }
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok((did, _)) = WebvhDid::from_did_url(s) {
            let _ = (did.log_url(), did.witness_url());
        }
    }
});
