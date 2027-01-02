//! Task 2.3: filtered export by named graph, on SQLite and redb.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered export is exact#Owner-custody graph excluded]] {level: integration}
#[test]
fn filtered_export_owner_custody_graph_excluded() {
    for b in BACKENDS {
        let f = fixture(b);
        let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
        let got = statement_counters(&cs);
        assert_eq!(
            got,
            {
                let mut v = vec![f.g1_a.n(), f.g1_c.n()];
                v.sort_unstable();
                v
            },
            "{b:?}: exactly the G1 events of the range, spanning closure aside"
        );
        assert!(!got.contains(&f.g2_b.n()), "{b:?}: nothing of G2");
        assert!(
            !got.contains(&f.default_b.n()),
            "{b:?}: nothing of the default graph"
        );
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered export is exact#Closure spanning two graphs]] {level: integration}
#[test]
fn filtered_export_closure_spanning_two_graphs() {
    for b in BACKENDS {
        let f = fixture(b);
        let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
        let got = statement_counters(&cs);
        assert!(
            !got.contains(&f.spanning.n()),
            "{b:?}: the closure is excluded whole"
        );
        assert!(
            !got.contains(&f.g2_b.n()),
            "{b:?}: no statement of G2 comes with it"
        );
        let reported = canon_counters(&cs.excluded);
        assert!(
            reported.contains(&f.spanning.n()) && reported.contains(&f.g2_b.n()),
            "{b:?}: the closure ids are reported, got {reported:?}"
        );
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered export is exact#Incremental cursor]] {level: integration}
#[test]
fn filtered_export_incremental_cursor() {
    for b in BACKENDS {
        let f = fixture(b);
        let cs = f.src.export_changes(50, &graphs(&[G1])).unwrap();
        assert_eq!(
            (cs.since_t, cs.to_t),
            (50, 53),
            "{b:?}: the range is (50, 53]"
        );
        let got = statement_counters(&cs);
        assert!(
            got.contains(&f.g1_a.n()),
            "{b:?}: the G1 event of transaction 51"
        );
        assert!(
            got.contains(&f.g1_c.n()),
            "{b:?}: the G1 event of transaction 53"
        );
        // from the cursor after 51, only the event of 53 remains
        let later = f.src.export_changes(f.t_a, &graphs(&[G1])).unwrap();
        let later = statement_counters(&later);
        assert!(
            !later.contains(&f.g1_a.n()) && later.contains(&f.g1_c.n()),
            "{b:?}"
        );
    }
}
