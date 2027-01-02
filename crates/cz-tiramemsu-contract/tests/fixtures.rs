//! Task 2.2: the fixture builds the same (canonical id, content, valid time, retracted, kind) set
//! on both backends.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use tiramemsu::Backend;

#[test]
fn fixture_sanity() {
    let sqlite = fixture(Backend::Sqlite);
    let redb = fixture(Backend::Redb);
    for f in [&sqlite, &redb] {
        assert_eq!(
            (f.t_a, f.t_b, f.t_c),
            (51, 52, 53),
            "G1 in 51 and 53, G2 in 52"
        );
    }
    let a = canonical_set(&sqlite.src, None);
    let b = canonical_set(&redb.src, None);
    assert!(!a.is_empty());
    // the files are distinct histories with their own origin numbers, so compare by content
    let strip = |v: &[String]| -> Vec<String> {
        let mut v: Vec<String> = v
            .iter()
            .map(|l| l.split_once(' ').unwrap().1.to_string())
            .collect();
        v.sort();
        v
    };
    assert_eq!(strip(&a), strip(&b));
}
