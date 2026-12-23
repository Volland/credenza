//! Named predicates (protocol-definitions "Named predicates are bounded queries", design D2): each
//! is a non-recursive union of at most 8 conjunctive patterns over the verified graphs, with no
//! negation, typed by its subject (a VID). The core evaluates them into `State.facts` before
//! `decide`.
//!
//! In a protocol document:
//!
//! ```json
//! "predicates": {
//!   "trustedIssuer": {
//!     "subject": "?a",
//!     "union": [{"where": [
//!       {"s": "?c", "p": "https://example.org/accredits", "o": "?a"},
//!       {"predicate": "registry", "arg": "?c"}
//!     ]}]
//!   }
//! }
//! ```
//!
//! A term is a variable `?name`, an absolute IRI, or a literal `{"@value", "@type"|"@language"}`.
//! An atom `{"predicate": p, "arg": ?x}` holds when `?x` is in `p`'s result; a reference cycle
//! (recursion) or an atom `{"not": …}` (negation) is refused at install.

use std::collections::{BTreeMap, BTreeSet};

use oxrdf::{Literal, NamedNode, Quad, Subject, Term};
use serde_json::{Map, Value};

use crate::error::{ProtocolError, child, invalid};

/// The most conjunctive patterns in one predicate's union.
pub const MAX_PATTERNS: usize = 8;
/// The most atoms in one conjunctive pattern.
pub const MAX_ATOMS: usize = 8;
/// The most predicates one protocol declares.
pub const MAX_PREDICATES: usize = 32;
/// The default step budget of evaluating every predicate of one protocol.
pub const DEFAULT_PREDICATE_BUDGET: u64 = 1_000_000;

/// A pattern term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PTerm {
    Var(String),
    Const(Term),
}

/// One atom of a conjunctive pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Atom {
    Triple {
        s: PTerm,
        p: PTerm,
        o: PTerm,
    },
    /// `name(arg)`: `arg` is in predicate `name`'s result.
    Pred {
        name: String,
        arg: PTerm,
    },
}

/// A named predicate: the subject variable and the union of conjunctive patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predicate {
    pub name: String,
    pub subject: String,
    pub union: Vec<Vec<Atom>>,
}

/// A protocol's predicates, in evaluation (dependency) order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Predicates {
    pub predicates: Vec<Predicate>,
}

/// Why evaluation failed (fail closed: no facts are produced).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PredicateError {
    #[error("predicate evaluation exceeded its budget")]
    Budget,
}

fn is_name(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.len() <= 64
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_var(s: &str) -> bool {
    s.strip_prefix('?').is_some_and(|v| {
        !v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn term_at(v: &Value, ptr: &str) -> Result<PTerm, ProtocolError> {
    match v {
        Value::String(s) if s.starts_with('?') => {
            if is_var(s) {
                Ok(PTerm::Var(s.clone()))
            } else {
                Err(invalid(ptr, "malformed variable"))
            }
        }
        Value::String(s) => match NamedNode::new(s.as_str()) {
            Ok(n) if s.contains(':') && !s.chars().any(char::is_whitespace) => {
                Ok(PTerm::Const(Term::NamedNode(n)))
            }
            _ => Err(invalid(ptr, "expected a variable or an absolute IRI")),
        },
        Value::Object(o) => {
            let bad = || invalid(ptr, "malformed literal");
            let lex = o.get("@value").and_then(Value::as_str).ok_or_else(bad)?;
            let lit = match (o.get("@type"), o.get("@language"), o.len()) {
                (None, None, 1) => Literal::new_simple_literal(lex),
                (Some(Value::String(t)), None, 2) => {
                    Literal::new_typed_literal(lex, NamedNode::new(t.as_str()).map_err(|_| bad())?)
                }
                (None, Some(Value::String(l)), 2) => {
                    Literal::new_language_tagged_literal(lex, l.as_str()).map_err(|_| bad())?
                }
                _ => return Err(bad()),
            };
            Ok(PTerm::Const(Term::Literal(lit)))
        }
        _ => Err(invalid(ptr, "expected a term")),
    }
}

fn field<'a>(o: &'a Map<String, Value>, k: &str) -> &'a Value {
    o.get(k).unwrap_or(&Value::Null)
}

fn atom_at(v: &Value, ptr: &str) -> Result<Atom, ProtocolError> {
    let o: &Map<String, Value> = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "an atom must be an object"))?;
    if o.contains_key("not") {
        return Err(invalid(
            child(ptr, "not"),
            "negation is not allowed in named predicates",
        ));
    }
    let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    match keys.as_slice() {
        ["o", "p", "s"] => Ok(Atom::Triple {
            s: term_at(field(o, "s"), &child(ptr, "s"))?,
            p: term_at(field(o, "p"), &child(ptr, "p"))?,
            o: term_at(field(o, "o"), &child(ptr, "o"))?,
        }),
        ["arg", "predicate"] => {
            let name = field(o, "predicate")
                .as_str()
                .filter(|n| is_name(n))
                .ok_or_else(|| invalid(child(ptr, "predicate"), "malformed predicate name"))?;
            Ok(Atom::Pred {
                name: name.to_string(),
                arg: term_at(field(o, "arg"), &child(ptr, "arg"))?,
            })
        }
        _ => {
            let unknown = o
                .keys()
                .find(|k| !["s", "p", "o", "predicate", "arg"].contains(&k.as_str()))
                .cloned()
                .unwrap_or_default();
            Err(invalid(
                ptr,
                format!("an atom is {{s, p, o}} or {{predicate, arg}} (found {unknown})"),
            ))
        }
    }
}

fn vars_of(a: &Atom, out: &mut BTreeSet<String>) {
    let mut add = |t: &PTerm| {
        if let PTerm::Var(v) = t {
            out.insert(v.clone());
        }
    };
    match a {
        Atom::Triple { s, p, o } => {
            add(s);
            add(p);
            add(o);
        }
        Atom::Pred { arg, .. } => add(arg),
    }
}

/// Parses and checks the `predicates` member: names, bounds, the subject variable in every
/// pattern, references to declared predicates only, and no recursion. The result is in dependency
/// order.
///
/// # Errors
///
/// `InvalidProtocol` naming the offending predicate (`recursion`, `negation`, bounds).
pub fn parse_predicates(v: &Value, ptr: &str) -> Result<Predicates, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "predicates must be an object"))?;
    if o.len() > MAX_PREDICATES {
        return Err(invalid(
            ptr,
            format!("more than {MAX_PREDICATES} predicates"),
        ));
    }
    let mut parsed: BTreeMap<String, (Predicate, String)> = BTreeMap::new();
    for (name, def) in o {
        let p = child(ptr, name);
        if !is_name(name) {
            return Err(invalid(&p, "malformed predicate name"));
        }
        let d = def
            .as_object()
            .ok_or_else(|| invalid(&p, "a predicate must be an object"))?;
        if let Some(k) = d
            .keys()
            .find(|k| !["subject", "union"].contains(&k.as_str()))
        {
            return Err(invalid(child(&p, k), format!("unknown keyword {k}")));
        }
        let subject = d
            .get("subject")
            .and_then(Value::as_str)
            .filter(|s| is_var(s))
            .ok_or_else(|| invalid(child(&p, "subject"), "the subject must be a variable"))?
            .to_string();
        let up = child(&p, "union");
        let union = d
            .get("union")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid(&up, "union must be an array"))?;
        if union.is_empty() || union.len() > MAX_PATTERNS {
            return Err(invalid(
                &up,
                format!("a predicate has 1 to {MAX_PATTERNS} conjunctive patterns"),
            ));
        }
        let mut patterns = Vec::new();
        for (i, c) in union.iter().enumerate() {
            let cp = child(&up, &i.to_string());
            let co = c
                .as_object()
                .ok_or_else(|| invalid(&cp, "a pattern must be an object"))?;
            if let Some(k) = co.keys().find(|k| k.as_str() != "where") {
                if k == "not" {
                    return Err(invalid(
                        child(&cp, k),
                        "negation is not allowed in named predicates",
                    ));
                }
                return Err(invalid(child(&cp, k), format!("unknown keyword {k}")));
            }
            let wp = child(&cp, "where");
            let atoms = co
                .get("where")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid(&wp, "where must be an array"))?;
            if atoms.is_empty() || atoms.len() > MAX_ATOMS {
                return Err(invalid(
                    &wp,
                    format!("a pattern has 1 to {MAX_ATOMS} atoms"),
                ));
            }
            let atoms: Vec<Atom> = atoms
                .iter()
                .enumerate()
                .map(|(j, a)| atom_at(a, &child(&wp, &j.to_string())))
                .collect::<Result<_, _>>()?;
            let mut vars = BTreeSet::new();
            for a in &atoms {
                vars_of(a, &mut vars);
            }
            if !vars.contains(&subject) {
                return Err(invalid(
                    &cp,
                    format!("the subject {subject} does not occur in the pattern"),
                ));
            }
            patterns.push(atoms);
        }
        parsed.insert(
            name.clone(),
            (
                Predicate {
                    name: name.clone(),
                    subject,
                    union: patterns,
                },
                p,
            ),
        );
    }
    // References and recursion: depth-first topological order over predicate references.
    let deps = |p: &Predicate| -> Vec<String> {
        let mut d: Vec<String> = p
            .union
            .iter()
            .flatten()
            .filter_map(|a| match a {
                Atom::Pred { name, .. } => Some(name.clone()),
                Atom::Triple { .. } => None,
            })
            .collect();
        d.sort();
        d.dedup();
        d
    };
    for (pred, ptr) in parsed.values() {
        for d in deps(pred) {
            if !parsed.contains_key(&d) {
                return Err(invalid(ptr, format!("refers to undeclared predicate {d}")));
            }
        }
    }
    let mut order: Vec<Predicate> = Vec::new();
    let mut done: BTreeSet<String> = BTreeSet::new();
    for start in parsed.keys() {
        // Iterative DFS with an explicit path, so a cycle of any length is found.
        let mut path: Vec<(String, Vec<String>)> = Vec::new();
        if done.contains(start) {
            continue;
        }
        let root = parsed.get(start).map(|(p, _)| deps(p)).unwrap_or_default();
        path.push((start.clone(), root));
        while let Some((name, rest)) = path.last_mut() {
            match rest.pop() {
                Some(d) if done.contains(&d) => {}
                Some(d) => {
                    if path.iter().any(|(n, _)| *n == d) {
                        let ptr = parsed.get(&d).map(|(_, p)| p.clone()).unwrap_or_default();
                        return Err(invalid(
                            ptr,
                            format!("recursion: predicate {d} refers to itself"),
                        ));
                    }
                    let next = parsed.get(&d).map(|(p, _)| deps(p)).unwrap_or_default();
                    path.push((d, next));
                }
                None => {
                    let name = name.clone();
                    path.pop();
                    if done.insert(name.clone())
                        && let Some((p, _)) = parsed.get(&name)
                    {
                        order.push(p.clone());
                    }
                }
            }
        }
    }
    Ok(Predicates { predicates: order })
}

// --- evaluation -------------------------------------------------------------------------------

fn subject_term(s: &Subject) -> Term {
    match s {
        Subject::NamedNode(n) => Term::NamedNode(n.clone()),
        Subject::BlankNode(b) => Term::BlankNode(b.clone()),
        #[allow(unreachable_patterns)]
        _ => Term::NamedNode(NamedNode::new_unchecked("urn:cz:unsupported-subject")),
    }
}

struct Budget(u64);

impl Budget {
    fn take(&mut self) -> Result<(), PredicateError> {
        self.0 = self.0.checked_sub(1).ok_or(PredicateError::Budget)?;
        Ok(())
    }
}

type Binding = BTreeMap<String, Term>;

fn unify(t: &PTerm, v: &Term, b: &mut Binding) -> bool {
    match t {
        PTerm::Const(c) => c == v,
        PTerm::Var(x) => match b.get(x) {
            Some(bound) => bound == v,
            None => {
                b.insert(x.clone(), v.clone());
                true
            }
        },
    }
}

/// The triples, with the candidates of a pattern found by predicate, or by subject and predicate.
struct Index {
    triples: Vec<(Term, Term, Term)>,
    all: Vec<usize>,
    by_p: BTreeMap<String, Vec<usize>>,
    by_sp: BTreeMap<(String, String), Vec<usize>>,
}

impl Index {
    fn new(quads: &[Quad]) -> Index {
        let triples: Vec<(Term, Term, Term)> = quads
            .iter()
            .map(|q| {
                (
                    subject_term(&q.subject),
                    Term::NamedNode(q.predicate.clone()),
                    q.object.clone(),
                )
            })
            .collect();
        let mut by_p: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_sp: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for (i, (ts, tp, _)) in triples.iter().enumerate() {
            by_p.entry(tp.to_string()).or_default().push(i);
            by_sp
                .entry((ts.to_string(), tp.to_string()))
                .or_default()
                .push(i);
        }
        Index {
            all: (0..triples.len()).collect(),
            triples,
            by_p,
            by_sp,
        }
    }

    /// The candidate triples of a pattern whose subject and predicate are `s` and `p` when known.
    fn candidates(&self, s: Option<&Term>, p: Option<&Term>) -> &[usize] {
        match (s, p) {
            (Some(s), Some(p)) => self
                .by_sp
                .get(&(s.to_string(), p.to_string()))
                .map_or(&[], Vec::as_slice),
            (None, Some(p)) => self.by_p.get(&p.to_string()).map_or(&[], Vec::as_slice),
            _ => &self.all,
        }
    }
}

/// The value of a pattern term under a binding, when it has one.
fn resolved<'a>(t: &'a PTerm, b: &'a Binding) -> Option<&'a Term> {
    match t {
        PTerm::Const(c) => Some(c),
        PTerm::Var(x) => b.get(x),
    }
}

fn solve(
    atoms: &[Atom],
    b: Binding,
    index: &Index,
    results: &BTreeMap<String, Vec<Term>>,
    budget: &mut Budget,
    out: &mut Vec<Binding>,
) -> Result<(), PredicateError> {
    let Some((first, rest)) = atoms.split_first() else {
        out.push(b);
        return Ok(());
    };
    match first {
        Atom::Triple { s, p, o } => {
            for &i in index.candidates(resolved(s, &b), resolved(p, &b)) {
                budget.take()?;
                let Some((ts, tp, to)) = index.triples.get(i) else {
                    continue;
                };
                let mut nb = b.clone();
                if unify(s, ts, &mut nb) && unify(p, tp, &mut nb) && unify(o, to, &mut nb) {
                    solve(rest, nb, index, results, budget, out)?;
                }
            }
        }
        Atom::Pred { name, arg } => {
            for v in results.get(name).into_iter().flatten() {
                budget.take()?;
                let mut nb = b.clone();
                if unify(arg, v, &mut nb) {
                    solve(rest, nb, index, results, budget, out)?;
                }
            }
        }
    }
    Ok(())
}

impl Predicates {
    /// Evaluates every predicate over the verified graphs `quads` (graph names ignored) and returns
    /// the facts `(predicate, vid)`: the subject bindings that are DIDs, sorted and each once.
    ///
    /// # Errors
    ///
    /// [`PredicateError::Budget`] when evaluation needs more than `budget` steps.
    // @tg: implements:: [[openspec:protocol-definitions#Named predicates are bounded queries]]
    pub fn eval(
        &self,
        quads: &[Quad],
        budget: u64,
    ) -> Result<Vec<(String, String)>, PredicateError> {
        let index = Index::new(quads);
        let mut budget = Budget(budget);
        let mut results: BTreeMap<String, Vec<Term>> = BTreeMap::new();
        let mut facts: BTreeSet<(String, String)> = BTreeSet::new();
        for p in &self.predicates {
            let mut found: Vec<Term> = Vec::new();
            let mut seen: BTreeSet<String> = BTreeSet::new();
            for conj in &p.union {
                let mut sols = Vec::new();
                solve(
                    conj,
                    Binding::new(),
                    &index,
                    &results,
                    &mut budget,
                    &mut sols,
                )?;
                for s in sols {
                    if let Some(v) = s.get(&p.subject)
                        && seen.insert(v.to_string())
                    {
                        found.push(v.clone());
                    }
                }
            }
            for v in &found {
                if let Term::NamedNode(n) = v
                    && n.as_str().starts_with("did:")
                {
                    facts.insert((p.name.clone(), n.as_str().to_string()));
                }
            }
            results.insert(p.name.clone(), found);
        }
        Ok(facts.into_iter().collect())
    }

    /// The predicate names, in evaluation order.
    pub fn names(&self) -> Vec<&str> {
        self.predicates.iter().map(|p| p.name.as_str()).collect()
    }
}
