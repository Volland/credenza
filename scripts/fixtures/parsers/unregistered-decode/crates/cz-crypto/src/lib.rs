//! Scratch copy of cz-crypto with an unregistered parser (seeded violation).
#![forbid(unsafe_code)]

pub fn decode_x(bytes: &[u8]) -> Option<u8> {
    bytes.first().copied()
}
