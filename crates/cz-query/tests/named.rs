//! The named-query evaluator (m3-named-queries task 5.3) over a small contact graph, with the
//! cost counters of design D5: the same queries, datasets and budgets as the hand-computed Lean
//! scenarios, so the step, binding and row limits fall at the same points.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_types
)]

use cz_model::query::{Budget, Limit, NamedQuery};
use cz_protocol::parse_named_query;
use cz_query::named::{eval_named, run_named};

type Triple = (String, String, String);

fn t(s: &str, p: &str, o: &str) -> Triple {
    (s.into(), p.into(), o.into())
}

/// What Bob sees: three contacts (8 triples).
fn visible() -> Vec<Triple> {
    vec![
        t("c1", "name", "Ann"),
        t("c1", "city", "Paris"),
        t("c1", "knows", "c2"),
        t("c2", "name", "Bo"),
        t("c2", "city", "Rome"),
        t("c2", "knows", "c3"),
        t("c3", "name", "Cy"),
        t("c3", "city", "Paris"),
    ]
}

fn q(text: &str, rows: u64, steps: u64, bindings: u64) -> NamedQuery {
    parse_named_query(
        &"h".into(),
        &"p".into(),
        Budget {
            rows,
            steps,
            bindings,
        },
        text,
    )
    .expect("in the subset")
}

fn big(text: &str) -> NamedQuery {
    q(text, 10, 1000, 1000)
}

fn row(xs: &[(&str, &str)]) -> Vec<(String, String)> {
    xs.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
}

const NAME: &str = "SELECT ?n WHERE { ?s <name> ?n }";
const JOIN: &str = "SELECT ?n ?m WHERE { ?s <knows> ?o . ?s <name> ?n . ?o <name> ?m }";
const PAIRS: &str = "SELECT ?s WHERE { ?s <city> ?c . ?t <city> ?d . FILTER(?c = ?d) }";

// @tg: verifies:: [[openspec:record-queries#Named queries see only the grantee view#Shared IRI across graphs]]
#[test]
fn named_binds_only_what_the_dataset_holds() {
    // The dataset is exactly what the grantee view holds; an IRI reused by an invisible graph
    // cannot add a row, because the evaluator never sees that graph.
    let got = eval_named(&visible(), &big("SELECT ?o WHERE { <c1> <city> ?o }"), &[]);
    assert_eq!(got, Ok(vec![row(&[("o", "Paris")])]));
    let mut owner = visible();
    owner.push(t("c1", "city", "Oslo"));
    let got = eval_named(&owner, &big("SELECT ?o WHERE { <c1> <city> ?o }"), &[]);
    assert_eq!(got, Ok(vec![row(&[("o", "Paris")]), row(&[("o", "Oslo")])]));
}

#[test]
fn named_projection_order_and_limit() {
    let got = eval_named(&visible(), &big(NAME), &[]).unwrap();
    assert_eq!(
        got,
        vec![
            row(&[("n", "Ann")]),
            row(&[("n", "Bo")]),
            row(&[("n", "Cy")])
        ]
    );
    // ORDER BY is stable: the two Paris rows keep dataset order.
    let got = eval_named(
        &visible(),
        &big("SELECT ?c ?s WHERE { ?s <city> ?c } ORDER BY ?c"),
        &[],
    )
    .unwrap();
    assert_eq!(
        got,
        vec![
            row(&[("c", "Paris"), ("s", "c1")]),
            row(&[("c", "Paris"), ("s", "c3")]),
            row(&[("c", "Rome"), ("s", "c2")]),
        ]
    );
    let got = eval_named(
        &visible(),
        &big("SELECT ?n WHERE { ?s <name> ?n } ORDER BY ?n LIMIT 2"),
        &[],
    )
    .unwrap();
    assert_eq!(got, vec![row(&[("n", "Ann")]), row(&[("n", "Bo")])]);
}

#[test]
fn named_parameters_and_filters() {
    let nq = big("SELECT ?s WHERE { ?s <city> $c }");
    let got = eval_named(&visible(), &nq, &row(&[("c", "Paris")])).unwrap();
    assert_eq!(got, vec![row(&[("s", "c1")]), row(&[("s", "c3")])]);
    let nq = big("SELECT ?s WHERE { ?s <city> ?c . FILTER(?c = $c) }");
    let got = eval_named(&visible(), &nq, &row(&[("c", "Rome")])).unwrap();
    assert_eq!(got, vec![row(&[("s", "c2")])]);
    let nq = big("SELECT ?s WHERE { ?s <name> \"Bo\" }");
    assert_eq!(
        eval_named(&visible(), &nq, &[]),
        Ok(vec![row(&[("s", "c2")])])
    );
}

// @tg: verifies:: [[openspec:record-queries#Query budgets are deterministic#Step limit hit]]
#[test]
fn named_steps_are_charged_per_pattern_before_the_join() {
    // 8 + 2*8 + 2*8 = 40 steps.
    let (steps, res) = run_named(&visible(), &q(JOIN, 10, 40, 1000), &[]);
    assert_eq!(steps, 40);
    assert_eq!(
        res.unwrap(),
        vec![
            row(&[("n", "Ann"), ("m", "Bo")]),
            row(&[("n", "Bo"), ("m", "Cy")])
        ]
    );
    // One step fewer stops in the third pattern, with its cost already charged.
    let (steps, res) = run_named(&visible(), &q(JOIN, 10, 39, 1000), &[]);
    assert_eq!((steps, res), (40, Err(Limit::Steps)));
    // The first pattern alone costs 8.
    let (steps, res) = run_named(&visible(), &q(JOIN, 10, 7, 1000), &[]);
    assert_eq!((steps, res), (8, Err(Limit::Steps)));
}

#[test]
fn named_bindings_are_the_largest_intermediate_set() {
    // Three city bindings, then 3 x 3 = 9.
    assert!(eval_named(&visible(), &q(PAIRS, 10, 1000, 9), &[]).is_ok());
    assert_eq!(
        eval_named(&visible(), &q(PAIRS, 10, 1000, 8), &[]),
        Err(Limit::Bindings)
    );
    assert_eq!(
        eval_named(&visible(), &q(PAIRS, 10, 1000, 2), &[]),
        Err(Limit::Bindings)
    );
}

#[test]
fn named_rows_over_the_budget_are_an_error_never_a_cut() {
    assert_eq!(
        eval_named(&visible(), &q(NAME, 3, 1000, 1000), &[]).map(|r| r.len()),
        Ok(3)
    );
    assert_eq!(
        eval_named(&visible(), &q(NAME, 2, 1000, 1000), &[]),
        Err(Limit::Rows)
    );
    // An explicit LIMIT within maxRows cuts without error.
    let nq = q("SELECT ?n WHERE { ?s <name> ?n } LIMIT 2", 2, 1000, 1000);
    assert_eq!(eval_named(&visible(), &nq, &[]).map(|r| r.len()), Ok(2));
}

#[test]
fn named_first_limit_reached_wins() {
    // Steps are checked before the join, bindings after it, rows last.
    let both = q(PAIRS, 1, 7, 2);
    assert_eq!(eval_named(&visible(), &both, &[]), Err(Limit::Steps));
    let both = q(PAIRS, 1, 1000, 2);
    assert_eq!(eval_named(&visible(), &both, &[]), Err(Limit::Bindings));
    let rows = q(PAIRS, 1, 1000, 1000);
    assert_eq!(eval_named(&visible(), &rows, &[]), Err(Limit::Rows));
}

#[test]
fn named_is_deterministic() {
    let nq = q(JOIN, 10, 40, 1000);
    assert_eq!(
        run_named(&visible(), &nq, &[]),
        run_named(&visible(), &nq, &[])
    );
}
