//! The RDFC-1.0 suite's poison and simple cases on wasm32 give the native results.
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn canonicalizes_and_bounds_on_every_target() {
    let simple = include_str!(
        "../../../../crates/cz-jsonld/tests/suites/rdf-canon/tests/rdfc10/test021-in.nq"
    );
    let want = include_str!(
        "../../../../crates/cz-jsonld/tests/suites/rdf-canon/tests/rdfc10/test021-rdfc10.nq"
    );
    let got =
        spike_s1_rdf_canon::canonicalize(simple, spike_s1_rdf_canon::Hash::Sha256, Some(10_000));
    assert_eq!(got.as_deref(), Ok(want));
    let poison = include_str!(
        "../../../../crates/cz-jsonld/tests/suites/rdf-canon/tests/rdfc10/test074-in.nq"
    );
    let r =
        spike_s1_rdf_canon::canonicalize(poison, spike_s1_rdf_canon::Hash::Sha256, Some(10_000));
    assert!(
        matches!(r, Err(ref e) if e.contains("HndqCallLimitExceeded")),
        "{r:?}"
    );
}
