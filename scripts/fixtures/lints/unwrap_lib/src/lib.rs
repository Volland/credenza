//! Seeded violation: unwrap in library code.

pub fn parse(s: &str) -> u32 {
    s.parse().unwrap()
}
