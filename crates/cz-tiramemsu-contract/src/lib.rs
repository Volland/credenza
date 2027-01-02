//! Contract tests of the pinned tiramemsu revision (`m0-tiramemsu-contract`, design D1).
//!
//! The crate has no code: its tests prove the behaviour Credenza relies on (filtered export by
//! named graph, filtered merge, composite signed bundles) against the exact revision the workspace
//! pins, so a tiramemsu bump that breaks one of them fails here and not in `cz-sync`.
#![forbid(unsafe_code)]

// The crate realizes the contract with tests, so its requirements are implemented here and
// verified by the tests in `tests/`:
// @tg: implements:: [[openspec:tiramemsu-contract#Pinned tiramemsu commit]]
// @tg: implements:: [[openspec:tiramemsu-contract#Filtered export is exact]]
// @tg: implements:: [[openspec:tiramemsu-contract#Filtered merge reproduces the partition]]
// @tg: implements:: [[openspec:tiramemsu-contract#Composite signed bundles]]
