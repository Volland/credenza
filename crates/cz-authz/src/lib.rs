//! The authorization decision, refining the Lean model `Credenza.Authz` line by line
//! (m0-authz-model design D4). Pure: no I/O, no clock, no floats, no hash-map iteration; fuel and
//! list order as in Lean. The differential oracle (`cz-oracle`) checks agreement.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod actions;
pub mod chain;
pub mod cond;
pub mod decide;
pub mod relay;
pub mod route;
pub mod scope;
pub mod view;

pub use decide::decide;
pub use route::route;
pub use view::visible;

#[cfg(test)]
mod tests {
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn builds_and_runs() {
        let two: u32 = core::hint::black_box(2);
        assert_eq!(two.checked_add(2), Some(4));
    }
}
