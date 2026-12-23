//! Named queries (design D5, D9): the types are fixed in this change; the language, its
//! evaluation and budgets belong to `m3-named-queries`. The gate ([`crate::request::gate_named`])
//! never lets a request reach [`eval_named`].
#![deny(clippy::disallowed_types)]

use cz_model::query::{Limit, NamedQuery};

use crate::view::GranteeView;

/// `datasetOf`: the named graphs of the view, concatenated.
pub fn dataset_of(view: &GranteeView) -> Vec<(String, String, String)> {
    view.entries()
        .iter()
        .flat_map(|e| e.graph.iter().cloned())
        .collect()
}

/// `evalNamed`: a placeholder with the model's signature (the Lean definition is an irreducible
/// total placeholder that answers no bindings).
///
/// # Errors
///
/// None in this change; `m3-named-queries` returns the exhausted budget.
pub fn eval_named(
    _dataset: &[(String, String, String)],
    _q: &NamedQuery,
    _args: &[(String, String)],
) -> Result<Vec<Vec<(String, String)>>, Limit> {
    Ok(Vec::new())
}
