//! The named-query template parser (m3-named-queries design D1, task 5.1): the SPARQL subset of a
//! protocol's `queries` declaration, parsed to the model's [`NamedQuery`].
//!
//! It mirrors `Credenza.Query.parse` in `lean/src/Credenza/Query/Named.lean` construct for
//! construct, so that a template means the same to the model and to the node (the differential run
//! of task 5.5 compares the parsed queries, not the text).
//!
//! Accepted: `SELECT ?v+ WHERE { (term term term '.'? | FILTER(term = term) '.'?)+ }
//! (ORDER BY ?v+)? (LIMIT n)?`, where a term is `?var`, `$param`, `<iri>`, `"literal"` or a
//! number. Everything else is an error: `OPTIONAL`, `UNION`, `GROUP BY`, property paths, nested
//! blocks, sub-selects, functions. An absent `LIMIT` is `rows + 1`, the least limit that lets an
//! oversized result show as `BudgetExceeded rows` (design D3: an overflow is an error, never a
//! silent cut).

use std::collections::BTreeSet;

use cz_model::Hash;
use cz_model::query::{Budget, NamedQuery, Term};

use crate::doc::{ProtocolDoc, QueryDecl};
use crate::error::{ProtocolError, child, invalid};
use crate::identity::{canonical_bytes, multihash_z};
use crate::shapes::{Constraints, Target};

/// Why a template does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NamedParseError(pub String);

fn err<T>(msg: &str) -> Result<T, NamedParseError> {
    Err(NamedParseError(msg.to_owned()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Kw(&'static str),
    Var(String),
    Param(String),
    Iri(String),
    Lit(String),
    Num(String),
    Sym(char),
}

const KEYWORDS: [&str; 6] = ["SELECT", "WHERE", "FILTER", "ORDER", "BY", "LIMIT"];

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The end of the run of characters from `from` that satisfy `pred`.
fn run_end(cs: &[char], from: usize, pred: fn(char) -> bool) -> usize {
    let mut i = from;
    while cs.get(i).is_some_and(|c| pred(*c)) {
        i += 1;
    }
    i
}

fn text_of(cs: &[char], from: usize, to: usize) -> String {
    cs.get(from..to).unwrap_or(&[]).iter().collect()
}

/// The text between `from` and the next `stop`, and the index after the `stop`.
fn until(cs: &[char], from: usize, stop: char) -> Option<(String, usize)> {
    let mut i = from;
    while let Some(c) = cs.get(i) {
        if *c == stop {
            return Some((text_of(cs, from, i), i + 1));
        }
        i += 1;
    }
    None
}

fn tokenize(text: &str) -> Result<Vec<Tok>, NamedParseError> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = cs.get(i) {
        i += 1;
        if matches!(c, ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if matches!(c, '{' | '}' | '.' | '(' | ')' | '=') {
            out.push(Tok::Sym(c));
        } else if c == '?' || c == '$' {
            let end = run_end(&cs, i, is_name_char);
            if end == i {
                return err("empty variable name");
            }
            let name = text_of(&cs, i, end);
            out.push(if c == '?' {
                Tok::Var(name)
            } else {
                Tok::Param(name)
            });
            i = end;
        } else if c == '<' {
            let Some((v, next)) = until(&cs, i, '>') else {
                return err("unterminated IRI");
            };
            out.push(Tok::Iri(v));
            i = next;
        } else if c == '"' {
            let Some((v, next)) = until(&cs, i, '"') else {
                return err("unterminated literal");
            };
            out.push(Tok::Lit(v));
            i = next;
        } else if c.is_ascii_digit() {
            let end = run_end(&cs, i, |d| d.is_ascii_digit());
            out.push(Tok::Num(text_of(&cs, i - 1, end)));
            i = end;
        } else if c.is_ascii_alphabetic() {
            let end = run_end(&cs, i, is_name_char);
            let word = text_of(&cs, i - 1, end).to_ascii_uppercase();
            let Some(kw) = KEYWORDS.iter().find(|k| **k == word) else {
                return err(&format!("unknown keyword {word}"));
            };
            out.push(Tok::Kw(kw));
            i = end;
        } else {
            return err("unexpected character");
        }
    }
    Ok(out)
}

fn term_of(t: &Tok) -> Result<Term, NamedParseError> {
    match t {
        Tok::Var(x) => Ok(Term::Var { x: x.clone() }),
        Tok::Param(x) => Ok(Term::Param { x: x.clone() }),
        Tok::Iri(v) => Ok(Term::Iri { v: v.clone() }),
        Tok::Lit(v) | Tok::Num(v) => Ok(Term::Lit { v: v.clone() }),
        Tok::Kw(_) | Tok::Sym(_) => err("expected a term"),
    }
}

type Pattern = Vec<(Term, Term, Term)>;
type Filters = Vec<(Term, Term)>;

/// `i` moved past an optional `.`.
fn skip_dot(ts: &[Tok], i: usize) -> usize {
    if ts.get(i) == Some(&Tok::Sym('.')) {
        i + 1
    } else {
        i
    }
}

/// The body of `WHERE { ... }`: triples and equality filters, up to the closing `}`. Returns the
/// index after it.
fn parse_body(ts: &[Tok], mut i: usize) -> Result<(Pattern, Filters, usize), NamedParseError> {
    let (mut pat, mut fs) = (Vec::new(), Vec::new());
    loop {
        match ts.get(i..).unwrap_or(&[]) {
            [Tok::Sym('}'), ..] => return Ok((pat, fs, i + 1)),
            [
                Tok::Kw("FILTER"),
                Tok::Sym('('),
                a,
                Tok::Sym('='),
                b,
                Tok::Sym(')'),
                ..,
            ] => {
                fs.push((term_of(a)?, term_of(b)?));
                i = skip_dot(ts, i + 6);
            }
            [s, p, o, ..] => {
                pat.push((term_of(s)?, term_of(p)?, term_of(o)?));
                i = skip_dot(ts, i + 3);
            }
            _ => return err("malformed pattern"),
        }
    }
}

/// The run of variables at `i`, and the index after it.
fn take_vars(ts: &[Tok], mut i: usize) -> (Vec<String>, usize) {
    let mut xs = Vec::new();
    while let Some(Tok::Var(x)) = ts.get(i) {
        xs.push(x.clone());
        i += 1;
    }
    (xs, i)
}

/// `SELECT ?x ... WHERE {`: the projection, and the index after the `{`.
fn parse_head(ts: &[Tok]) -> Result<(Vec<String>, usize), NamedParseError> {
    if ts.first() != Some(&Tok::Kw("SELECT")) {
        return err("expected SELECT");
    }
    let (xs, i) = take_vars(ts, 1);
    if xs.is_empty() {
        return err("empty projection");
    }
    match ts.get(i..).unwrap_or(&[]) {
        [Tok::Kw("WHERE"), Tok::Sym('{'), ..] => Ok((xs, i + 2)),
        _ => err("expected WHERE {"),
    }
}

/// A `LIMIT` operand. An operand beyond `u64` saturates: the model's `Nat` is unbounded, and any
/// limit above every budget is refused at install the same way.
fn limit_of(digits: &str) -> u64 {
    digits.chars().fold(0u64, |acc, d| {
        acc.saturating_mul(10)
            .saturating_add(u64::from(d.to_digit(10).unwrap_or(0)))
    })
}

/// `ORDER BY ?x ...` and `LIMIT n`, both optional, in that order.
fn parse_tail(ts: &[Tok]) -> Result<(Vec<String>, Option<u64>), NamedParseError> {
    match ts {
        [] => Ok((Vec::new(), None)),
        [Tok::Kw("LIMIT"), Tok::Num(n)] => Ok((Vec::new(), Some(limit_of(n)))),
        [Tok::Kw("ORDER"), Tok::Kw("BY"), ..] => {
            let (xs, i) = take_vars(ts, 2);
            if xs.is_empty() {
                return err("empty ORDER BY");
            }
            match ts.get(i..).unwrap_or(&[]) {
                [] => Ok((xs, None)),
                [Tok::Kw("LIMIT"), Tok::Num(n)] => Ok((xs, Some(limit_of(n)))),
                _ => err("malformed ORDER BY or LIMIT"),
            }
        }
        _ => err("trailing input"),
    }
}

fn terms_of_pattern(pat: &Pattern) -> Vec<&Term> {
    pat.iter().flat_map(|(s, p, o)| [s, p, o]).collect()
}

/// The `$parameters` of a template, in order of first use.
fn params_of(pat: &Pattern, fs: &Filters) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let filter_terms = fs.iter().flat_map(|(a, b)| [a, b]);
    for t in terms_of_pattern(pat).into_iter().chain(filter_terms) {
        if let Term::Param { x } = t
            && !out.contains(x)
        {
            out.push(x.clone());
        }
    }
    out
}

/// Parse a template (design D1). The hash, protocol and budget come from the declaration, not from
/// the text. Rejects anything outside the subset, a projected or ordered variable that the pattern
/// never binds, and an `ORDER BY` variable that is not projected.
///
/// # Errors
///
/// [`NamedParseError`] naming the first construct that is outside the subset.
pub fn parse_named_query(
    hash: &Hash,
    protocol: &Hash,
    budget: Budget,
    text: &str,
) -> Result<NamedQuery, NamedParseError> {
    parse_inner(hash, protocol, budget, text).map(|(q, _)| q)
}

/// [`parse_named_query`], and the `LIMIT` the text wrote (`None` when it wrote none).
fn parse_inner(
    hash: &Hash,
    protocol: &Hash,
    budget: Budget,
    text: &str,
) -> Result<(NamedQuery, Option<u64>), NamedParseError> {
    let ts = tokenize(text)?;
    let (project, after_head) = parse_head(&ts)?;
    let (pattern, filters, after_body) = parse_body(&ts, after_head)?;
    let (order_by, limit) = parse_tail(ts.get(after_body..).unwrap_or(&[]))?;
    if pattern.is_empty() {
        return err("empty pattern");
    }
    let bound = terms_of_pattern(&pattern);
    let is_bound = |x: &String| {
        bound
            .iter()
            .any(|t| matches!(t, Term::Var { x: y } if y == x))
    };
    if !project.iter().all(is_bound) {
        return err("unbound projected variable");
    }
    if !order_by.iter().all(|x| project.contains(x)) {
        return err("ORDER BY variable not projected");
    }
    let filter_ok = |t: &Term| match t {
        Term::Var { x } => is_bound(x),
        _ => true,
    };
    if !filters.iter().all(|(a, b)| filter_ok(a) && filter_ok(b)) {
        return err("unbound FILTER variable");
    }
    let query = NamedQuery {
        hash: hash.clone(),
        protocol: protocol.clone(),
        params: params_of(&pattern, &filters),
        pattern,
        filters,
        project,
        order_by,
        limit: limit.unwrap_or(budget.rows.saturating_add(1)),
        budget,
    };
    Ok((query, limit))
}

/// The most rows a named query may budget (design D4).
pub const MAX_ROWS_CEILING: u64 = 10_000;
/// The most evaluation steps a named query may budget (design D4).
pub const MAX_STEPS_CEILING: u64 = 1_000_000;
/// The most intermediate bindings a named query may budget (design D4).
pub const MAX_BINDINGS_CEILING: u64 = 100_000;

/// A query a protocol declares: its id and the model's [`NamedQuery`], hashed by [`query_hash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredQuery {
    pub id: String,
    pub query: NamedQuery,
}

/// The hash the owner approves (design D2): `z…` over the JCS of the protocol's URI, the query id,
/// its parameters, its template and its budget. The URI, not the protocol hash, so that an
/// unchanged query keeps its approval across a protocol update and two protocols never share a
/// hash.
pub fn query_hash(uri: &str, q: &QueryDecl, params: &[String], budget: Budget) -> Option<String> {
    let v = serde_json::json!({
        "protocol": uri,
        "id": q.id,
        "params": params,
        "template": q.template,
        "budget": {"rows": budget.rows, "steps": budget.steps, "bindings": budget.bindings},
    });
    canonical_bytes(&v).map(|b| multihash_z(&b))
}

/// The named queries of a validated document, as the model sees them under protocol `protocol`.
/// A declaration that does not parse or has no budget is left out (install refuses it first).
pub fn declared_queries(doc: &ProtocolDoc, protocol: &Hash) -> Vec<DeclaredQuery> {
    doc.queries
        .iter()
        .filter_map(|q| {
            let budget = Budget {
                rows: q.max_rows?,
                steps: q.max_steps?,
                bindings: q.max_bindings?,
            };
            let parsed = parse_named_query(&String::new(), protocol, budget, &q.template).ok()?;
            let hash = query_hash(&doc.uri, q, &parsed.params, budget)?;
            Some(DeclaredQuery {
                id: q.id.clone(),
                query: NamedQuery { hash, ..parsed },
            })
        })
        .collect()
}

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// The predicates and classes the protocol's own shapes talk about.
fn vocabulary(doc: &ProtocolDoc) -> (BTreeSet<String>, BTreeSet<String>) {
    fn walk(c: &Constraints, preds: &mut BTreeSet<String>, classes: &mut BTreeSet<String>) {
        classes.extend(c.class.iter().cloned());
        for p in &c.properties {
            preds.insert(p.path.clone());
            walk(&p.constraints, preds, classes);
        }
    }
    let (mut preds, mut classes) = (BTreeSet::new(), BTreeSet::new());
    for shapes in doc.types.iter().filter_map(|t| t.shapes.as_ref()) {
        for n in &shapes.shapes {
            for t in &n.targets {
                if let Target::Class(c) = t {
                    classes.insert(c.clone());
                }
            }
            walk(&n.constraints, &mut preds, &mut classes);
        }
    }
    (preds, classes)
}

fn ceiling(q: &QueryDecl, key: &str, value: Option<u64>, max: u64) -> Result<u64, ProtocolError> {
    let at = child(&q.pointer, key);
    let v = value.ok_or_else(|| invalid(&at, format!("query {} declares no {key}", q.id)))?;
    if v > max {
        return Err(invalid(
            &at,
            format!("query {}: {key} {v} is above {max}", q.id),
        ));
    }
    Ok(v)
}

/// Install validation of a protocol's named queries (design D3, D4): every budget present and
/// within its ceiling, every template in the subset with a `LIMIT` that fits `maxRows`, the
/// declared parameters equal to the template's, and every constant predicate and class a
/// vocabulary term of the protocol's own shapes. Each failure is an `InvalidProtocol` naming the
/// query.
///
/// # Errors
///
/// `InvalidProtocol` at the first offending query member.
// @tg: implements:: [[openspec:protocol-definitions#Named queries are declared with budgets]]
pub(crate) fn check_queries(doc: &ProtocolDoc) -> Result<(), ProtocolError> {
    let vocab = if doc.queries.is_empty() {
        None
    } else {
        Some(vocabulary(doc))
    };
    for q in &doc.queries {
        let rows = ceiling(q, "maxRows", q.max_rows, MAX_ROWS_CEILING)?;
        let steps = ceiling(q, "maxSteps", q.max_steps, MAX_STEPS_CEILING)?;
        let bindings = ceiling(q, "maxBindings", q.max_bindings, MAX_BINDINGS_CEILING)?;
        let budget = Budget {
            rows,
            steps,
            bindings,
        };
        let (nq, written) = parse_inner(&String::new(), &String::new(), budget, &q.template)
            .map_err(|e| {
                invalid(
                    child(&q.pointer, "template"),
                    format!("query {}: {e}", q.id),
                )
            })?;
        if let Some(l) = written
            && l > rows
        {
            return Err(invalid(
                child(&q.pointer, "template"),
                format!("query {}: LIMIT {l} is above maxRows {rows}", q.id),
            ));
        }
        let declared: BTreeSet<&String> = q.params.iter().collect();
        let used: BTreeSet<&String> = nq.params.iter().collect();
        if declared != used || declared.len() != q.params.len() {
            return Err(invalid(
                child(&q.pointer, "params"),
                format!(
                    "query {}: params must name exactly the template's parameters",
                    q.id
                ),
            ));
        }
        let (preds, classes) = vocab.as_ref().cloned().unwrap_or_default();
        for (_, p, o) in &nq.pattern {
            if let Term::Iri { v } = p {
                if v != RDF_TYPE && !preds.contains(v) {
                    return Err(invalid(
                        child(&q.pointer, "template"),
                        format!(
                            "query {} reads predicate {v}, which no type of the protocol declares",
                            q.id
                        ),
                    ));
                }
                if v == RDF_TYPE
                    && let Term::Iri { v: class } = o
                    && !classes.contains(class)
                {
                    return Err(invalid(
                        child(&q.pointer, "template"),
                        format!(
                            "query {} reads class {class}, which no type of the protocol declares",
                            q.id
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: Budget = Budget {
        rows: 10,
        steps: 100,
        bindings: 100,
    };

    fn parse(text: &str) -> Result<NamedQuery, NamedParseError> {
        parse_named_query(&"h".to_owned(), &"p".to_owned(), B, text)
    }

    fn var(x: &str) -> Term {
        Term::Var { x: x.to_owned() }
    }
    fn iri(v: &str) -> Term {
        Term::Iri { v: v.to_owned() }
    }

    #[test]
    fn named_parses_the_whole_subset() {
        let q = parse("SELECT ?s WHERE { ?s <p> $c . FILTER($c = \"x\") } ORDER BY ?s LIMIT 2")
            .expect("in the subset");
        assert_eq!(q.params, vec!["c".to_owned()]);
        assert_eq!(q.project, vec!["s".to_owned()]);
        assert_eq!(q.order_by, vec!["s".to_owned()]);
        assert_eq!(q.limit, 2);
        assert_eq!(
            q.pattern,
            vec![(var("s"), iri("p"), Term::Param { x: "c".into() })]
        );
        assert_eq!(
            q.filters,
            vec![(Term::Param { x: "c".into() }, Term::Lit { v: "x".into() })]
        );
    }

    #[test]
    fn named_absent_limit_is_rows_plus_one() {
        assert_eq!(
            parse("SELECT ?n WHERE { ?s <name> ?n }")
                .expect("parses")
                .limit,
            11
        );
        assert_eq!(
            parse("SELECT ?n WHERE { ?s <name> ?n } ORDER BY ?n")
                .expect("parses")
                .limit,
            11
        );
    }

    #[test]
    fn named_keywords_are_case_insensitive_and_dots_optional() {
        let q = parse("select ?s ?o where { ?s <p> ?o ?o <p> ?s . } limit 3").expect("parses");
        assert_eq!(q.pattern.len(), 2);
        assert_eq!(q.limit, 3);
    }

    #[test]
    fn named_params_in_order_of_first_use() {
        let q = parse("SELECT ?s WHERE { ?s <p> $b . ?s <q> $a . FILTER($b = $c) }").expect("ok");
        assert_eq!(
            q.params,
            vec!["b".to_owned(), "a".to_owned(), "c".to_owned()]
        );
    }

    #[test]
    fn named_numbers_are_literals() {
        let q = parse("SELECT ?s WHERE { ?s <age> 42 }").expect("parses");
        assert_eq!(
            q.pattern.first().map(|t| t.2.clone()),
            Some(Term::Lit { v: "42".into() })
        );
    }

    #[test]
    fn named_huge_limit_saturates() {
        let q = parse("SELECT ?s WHERE { ?s <p> ?o } LIMIT 99999999999999999999999").expect("ok");
        assert_eq!(q.limit, u64::MAX);
    }

    #[test]
    fn named_rejects_every_construct_outside_the_subset() {
        for bad in [
            "SELECT ?s WHERE { OPTIONAL { ?s <p> ?o } }",
            "SELECT ?s WHERE { ?s <p> ?o } ORDER BY ?o",
            "SELECT ?q WHERE { ?s <p> ?o }",
            "SELECT ?s WHERE { }",
            "SELECT * WHERE { ?s <p> ?o }",
            "SELECT ?s WHERE { ?s <p> ?o } GROUP BY ?s",
            "SELECT ?s WHERE { { ?s <p> ?o } UNION { ?s <q> ?o } }",
            "SELECT ?s WHERE { ?s <p>/<q> ?o }",
            "SELECT ?s WHERE { ?s <p> ?o . FILTER(?z = ?o) }",
            "SELECT ?s WHERE { ?s <p> ?o . FILTER(?s < ?o) }",
            "SELECT ?s WHERE { ?s <p> ?o } LIMIT",
            "SELECT ?s WHERE { ?s <p> ?o } LIMIT 1 LIMIT 2",
            "SELECT ?s WHERE { ?s <p> ?o } ORDER BY",
            "SELECT ?s WHERE { ?s <p> ?o } extra",
            "SELECT ?s WHERE { ?s <p> ?o",
            "SELECT ?s WHERE { ?s <p ?o }",
            "SELECT ?s WHERE { ?s <p> \"open }",
            "SELECT ? WHERE { ?s <p> ?o }",
            "SELECT ?s WHERE { ?s <p> ?o } # comment",
            "ASK { ?s <p> ?o }",
            "",
        ] {
            assert!(parse(bad).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn named_never_panics_on_odd_input() {
        for s in [
            "{",
            "}",
            "SELECT",
            "SELECT ?a WHERE {",
            "SELECT ?a WHERE { ?a",
            "\u{0}",
            "é",
        ] {
            let _ = parse(s);
        }
    }
}
