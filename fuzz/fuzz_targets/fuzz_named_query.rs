//! Named-query template parsing never panics on untrusted text, and an accepted template yields a
//! query whose projected and ordered variables are bound, whose parameters are distinct
//! (m3-named-queries task 5.1).
#![no_main]

use cz_model::query::{Budget, Term};
use cz_protocol::parse_named_query;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let budget = Budget { rows: 10, steps: 100, bindings: 100 };
    let (hash, protocol) = ("h".to_owned(), "p".to_owned());
    if let Ok(q) = parse_named_query(&hash, &protocol, budget, text) {
        assert!(!q.pattern.is_empty());
        assert!(!q.project.is_empty());
        let bound = |x: &String| {
            q.pattern.iter().any(|(s, p, o)| {
                [s, p, o].iter().any(|t| matches!(t, Term::Var { x: y } if y == x))
            })
        };
        assert!(q.project.iter().all(bound));
        assert!(q.order_by.iter().all(|x| q.project.contains(x)));
        let mut seen = std::collections::BTreeSet::new();
        assert!(q.params.iter().all(|p| seen.insert(p.clone())));
    }
});
