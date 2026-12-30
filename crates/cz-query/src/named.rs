//! Named queries (m3-named-queries design D5, task 5.3): the evaluator of `Credenza.Query.run`
//! over the dataset of a [`GranteeView`], with the model's cost counters.
//!
//! Patterns are joined left to right from the single empty binding. Joining one pattern over `n`
//! bindings and `m` dataset triples charges `n * m` steps *before* the join runs and checks the
//! size of the new binding set after it, so the first limit reached (steps, then bindings, then
//! rows at the end) is the one reported, at the same points as the Lean model. Nothing here reads
//! a clock.
#![deny(clippy::disallowed_types)]

use cz_model::query::{Limit, NamedQuery, Term};

use crate::view::GranteeView;

/// `datasetOf`: the named graphs of the view, concatenated.
// @tg: implements:: [[openspec:record-queries#Named queries see only the grantee view]] {note: "the dataset is built from the grantee view alone"}
pub fn dataset_of(view: &GranteeView) -> Vec<(String, String, String)> {
    view.entries()
        .iter()
        .flat_map(|e| e.graph.iter().cloned())
        .collect()
}

type Binding = Vec<(String, String)>;
type Triple = (String, String, String);

fn lookup<'a>(b: &'a [(String, String)], x: &str) -> Option<&'a str> {
    b.iter().find(|(k, _)| k == x).map(|(_, v)| v.as_str())
}

/// Extend `b` so that `t` denotes `v`; `None` when it cannot (Lean `unify`).
fn unify(args: &[(String, String)], b: &mut Binding, t: &Term, v: &str) -> bool {
    match t {
        Term::Var { x } => match lookup(b, x) {
            Some(w) => w == v,
            None => {
                b.push((x.clone(), v.to_owned()));
                true
            }
        },
        Term::Param { x } => lookup(args, x) == Some(v),
        Term::Iri { v: c } | Term::Lit { v: c } => c == v,
    }
}

fn match_triple(
    args: &[(String, String)],
    b: &Binding,
    pat: &(Term, Term, Term),
    t: &Triple,
) -> Option<Binding> {
    let mut nb = b.clone();
    (unify(args, &mut nb, &pat.0, &t.0)
        && unify(args, &mut nb, &pat.1, &t.1)
        && unify(args, &mut nb, &pat.2, &t.2))
    .then_some(nb)
}

/// The value `t` denotes under `b`, if it denotes one (Lean `valueOf`).
fn value_of<'a>(
    args: &'a [(String, String)],
    b: &'a [(String, String)],
    t: &'a Term,
) -> Option<&'a str> {
    match t {
        Term::Var { x } => lookup(b, x),
        Term::Param { x } => lookup(args, x),
        Term::Iri { v } | Term::Lit { v } => Some(v),
    }
}

fn passes(args: &[(String, String)], fs: &[(Term, Term)], b: &Binding) -> bool {
    fs.iter().all(|(a, c)| {
        matches!((value_of(args, b, a), value_of(args, b, c)), (Some(x), Some(y)) if x == y)
    })
}

fn order_key(ord: &[String], row: &Binding) -> Vec<String> {
    ord.iter()
        .map(|x| lookup(row, x).unwrap_or("").to_owned())
        .collect()
}

/// `run`: the steps charged and the result. Filters, projection and ordering cost no steps; the
/// `LIMIT` applies, then the result is checked against the rows budget.
// @tg: implements:: [[openspec:record-queries#Query budgets are deterministic]] {note: "D5 counters"}
pub fn run_named(
    dataset: &[Triple],
    q: &NamedQuery,
    args: &[(String, String)],
) -> (u64, Result<Vec<Binding>, Limit>) {
    let m = dataset.len() as u64;
    let mut steps: u64 = 0;
    let mut bs: Vec<Binding> = vec![Vec::new()];
    for pat in &q.pattern {
        steps = steps.saturating_add((bs.len() as u64).saturating_mul(m));
        if q.budget.steps < steps {
            return (steps, Err(Limit::Steps));
        }
        let mut next = Vec::new();
        for b in &bs {
            next.extend(dataset.iter().filter_map(|t| match_triple(args, b, pat, t)));
        }
        if q.budget.bindings < next.len() as u64 {
            return (steps, Err(Limit::Bindings));
        }
        bs = next;
    }
    let mut rows: Vec<Binding> = bs
        .iter()
        .filter(|b| passes(args, &q.filters, b))
        .map(|b| {
            q.project
                .iter()
                .filter_map(|x| lookup(b, x).map(|v| (x.clone(), v.to_owned())))
                .collect()
        })
        .collect();
    rows.sort_by_cached_key(|r| order_key(&q.order_by, r));
    rows.truncate(usize::try_from(q.limit).unwrap_or(usize::MAX));
    if q.budget.rows < rows.len() as u64 {
        return (steps, Err(Limit::Rows));
    }
    (steps, Ok(rows))
}

/// `evalNamed`: the bindings of the query over `dataset`, or the first budget it exhausts.
///
/// # Errors
///
/// The [`Limit`] reached first: steps, then bindings (per pattern), then rows (at the end).
pub fn eval_named(
    dataset: &[Triple],
    q: &NamedQuery,
    args: &[(String, String)],
) -> Result<Vec<Binding>, Limit> {
    run_named(dataset, q, args).1
}
