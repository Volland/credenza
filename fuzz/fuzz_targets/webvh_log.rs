//! did:webvh log verification never panics on untrusted bytes, and a log it accepts is
//! re-verified identically from its own serialization (m1-storage-ingest task 4.5). The same
//! input also goes through the DID-string parser and, split at the first 0xff byte, serves as a
//! log plus a witness file. As text it also goes through the M2 identity parsers (m2-tsp-identity
//! group 2): `did:web` and `did:peer:2` identifiers, the role table, X-Wing Multikeys, and as a
//! JSON document the route service and hybrid key readers.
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
        if let Ok(did) = cz_identity::WebDid::parse(s) {
            let _ = (did.document_url(), did.host(), did.port());
        }
        if let Ok(doc) = cz_identity::peer_document(s) {
            let _ = cz_identity::hybrid_keys(&doc);
            let _ = cz_identity::classical_keys(&doc);
        }
        for role in [
            cz_identity::Role::Owner,
            cz_identity::Role::Node,
            cz_identity::Role::Agent,
            cz_identity::Role::Pairwise,
        ] {
            let _ = cz_identity::check_role(s, role);
        }
        let _ = cz_identity::check_node_vid(s, "relay.example");
        if let Some(pk) = cz_identity::xwing_from_multikey(s) {
            assert_eq!(cz_identity::xwing_multikey(&pk), s, "X-Wing multikeys are canonical");
        }
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(s) {
            let _ = cz_identity::route_of(&doc);
            let _ = cz_identity::route_names(&doc, "did:web:relay.example");
            let _ = cz_identity::hybrid_keys(&doc);
            let _ = cz_identity::document_method(&doc, "#key-1");
        }
    }
});
