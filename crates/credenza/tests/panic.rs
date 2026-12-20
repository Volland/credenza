//! Panic containment (m0-bindings task 2.5, design D5).
#![cfg(feature = "test-panic")]
#![allow(clippy::unwrap_used)]

use credenza::CredenzaError;

#[test]
fn panic_is_contained() {
    let e = credenza::contain(credenza::__panic_for_test).unwrap_err();
    assert_eq!(e, CredenzaError::InternalError("internal error".into()));
    assert_eq!(e.code(), "InternalError");
    assert!(!e.to_string().contains("secret payload"));
}
