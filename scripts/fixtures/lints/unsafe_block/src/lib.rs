//! Seeded violation: an unsafe block in a hand-written crate (no #![forbid] needed: the workspace lint forbids it).

pub fn read(p: *const u8) -> u8 {
    unsafe { *p }
}
