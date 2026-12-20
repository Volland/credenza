//! Oracle case decoding never panics, whatever the bytes (m0-authz-model task 6.7).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cz_model::decode_case(data);
});
