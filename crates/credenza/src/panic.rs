//! Panic containment (design D5): a panic inside the facade surfaces as `InternalError` with a
//! fixed message, never its payload; release builds print nothing for it either.

use crate::CredenzaError;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;

static HOOK: Once = Once::new();

fn install_hook() {
    HOOK.call_once(|| {
        if !cfg!(debug_assertions) {
            std::panic::set_hook(Box::new(|_| {}));
        }
    });
}

/// Run `f`, turning a panic into `InternalError("internal error")`. Bindings wrap every export.
// @tg: implements:: [[openspec:language-bindings#Errors are typed and panics do not cross]]
pub fn contain<T>(f: impl FnOnce() -> Result<T, CredenzaError>) -> Result<T, CredenzaError> {
    install_hook();
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(CredenzaError::InternalError("internal error".into())))
}

/// Panics: the bindings' panic-containment tests call it (feature `test-panic` only).
#[cfg(feature = "test-panic")]
#[allow(clippy::panic)]
pub fn __panic_for_test() -> Result<(), CredenzaError> {
    panic!("secret payload that must not cross the boundary");
}
