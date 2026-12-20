//! Serde types mirroring the Lean model (no logic).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

#[cfg(test)]
mod tests {
    use wasm_bindgen_test::wasm_bindgen_test;

    // @tg: verifies:: [[openspec:build-toolchain#Core crates are portable and effect-free#wasm32 build]]
    #[wasm_bindgen_test]
    fn builds_and_runs() {
        let two: u32 = core::hint::black_box(2);
        assert_eq!(two.checked_add(2), Some(4));
    }
}
