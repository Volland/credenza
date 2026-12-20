//! S2 round trips, natively and on wasm32 (`cargo test --target wasm32-unknown-unknown`).
use s2_spike::{direct, nested};
use tsp_sdk::definitions::{VidEncryptionKeyType as Enc, VidSignatureKeyType as Sig};
use wasm_bindgen_test::wasm_bindgen_test;

const MSG: &[u8] = b"credenza s2 round trip";

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn direct_pq() {
    let d = direct(Sig::MlDsa65, Enc::MlKem768X25519, MSG).unwrap();
    assert_eq!(
        (d.message.as_slice(), d.signature.as_str()),
        (MSG, "MlDsa65")
    );
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nested_pq() {
    let d = nested(Sig::MlDsa65, Enc::MlKem768X25519, MSG).unwrap();
    assert_eq!(d.message, MSG);
}
