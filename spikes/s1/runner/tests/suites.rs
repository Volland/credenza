//! `cargo test -p spike-s1 -- --nocapture suites`: pass/total per suite and candidate.
#![allow(clippy::print_stdout)]

use spike_s1::{Canon, expansion, rdfc};

fn show(r: &spike_s1::Report) {
    println!("{}", r.line());
    for (id, why) in &r.failed {
        println!("  FAIL {id}: {why}");
    }
    for (id, why) in &r.other_code {
        println!("  other code {id}: {why}");
    }
}

#[test]
fn suites() {
    show(&expansion());
    show(&rdfc(Canon::RdfCanon(Some(10_000))));
    show(&rdfc(Canon::SsiRdf));
}
