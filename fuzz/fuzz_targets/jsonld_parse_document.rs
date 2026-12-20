//! JSON-LD documents of any bytes: parsing under the limits, then pinned expansion and bounded
//! canonicalization, never panic and never overflow the stack (m0-pinned-jsonld task 3.4).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = cz_jsonld::Limits {
        max_hndq_calls: 200,
        ..cz_jsonld::Limits::default()
    };
    if cz_jsonld::parse_document(data, &limits).is_ok() {
        let store = cz_jsonld::BuiltinStore;
        let pins = cz_jsonld::PinManifest::builtin();
        if let Ok(ds) = cz_jsonld::expand(data, &store, &pins, &limits) {
            let _ = cz_jsonld::canonicalize(&ds, cz_jsonld::CanonHash::Sha256, &limits);
        }
    }
});
