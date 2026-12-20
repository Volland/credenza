//! Task 2.1: the proof set on a `CredenzaGrant`, and what a proof set does and does not bind.
use s3_spike::{Suite, prove, verify_all};
use serde_json::Value;
use wasm_bindgen_test::wasm_bindgen_test;

fn grant() -> Value {
    serde_json::from_str(include_str!("../fixtures/credenza-grant.json")).unwrap()
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn both_proofs_verify() {
    let signed = prove(&grant(), "2026-12-20T00:00:00Z").unwrap();
    let r: Vec<_> = verify_all(&signed).into_iter().map(|(_, r)| r).collect();
    assert_eq!(
        r,
        vec![Ok(Suite::EddsaRdfc2022), Ok(Suite::Mldsa65Rdfc2024)]
    );
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_changed_scope_breaks_both_proofs() {
    let mut signed = prove(&grant(), "2026-12-20T00:00:00Z").unwrap();
    signed["credentialSubject"]["grant"]["mayDelegate"] = Value::from(5);
    assert!(verify_all(&signed).iter().all(|(_, r)| r.is_err()));
}

/// Design D2 option `di-proof-set`: nothing binds the two proofs, so stripping the ML-DSA proof
/// leaves a credential whose remaining proof still verifies. The acceptance model's proof
/// strength (D1) is what turns this into `classical` instead of a silent pass.
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stripping_one_proof_leaves_the_other_valid() {
    let mut signed = prove(&grant(), "2026-12-20T00:00:00Z").unwrap();
    let ed = signed["proof"][0].clone();
    signed["proof"] = ed;
    let r: Vec<_> = verify_all(&signed).into_iter().map(|(_, r)| r).collect();
    assert_eq!(r, vec![Ok(Suite::EddsaRdfc2022)]);
}
