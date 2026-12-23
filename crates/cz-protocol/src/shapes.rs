//! The closed SHACL subset (protocol-definitions "Shapes use a closed SHACL subset", design D2):
//! `sh:targetClass`, `sh:property`, `sh:path` (one IRI), `sh:minCount`, `sh:maxCount`,
//! `sh:datatype`, `sh:class`, `sh:nodeKind`, `sh:in`, `sh:minLength` and `sh:maxLength`, evaluated
//! over a `cz-jsonld` dataset under a step budget. No `sh:pattern`, no SPARQL, no complex paths.
//!
//! In a protocol document a type's `shapes` is an array of node shapes written with these keys:
//!
//! ```json
//! {"id": "https://example.org/shapes#Person",
//!  "sh:targetClass": "https://schema.org/Person",
//!  "sh:property": [{"sh:path": "https://schema.org/name", "sh:minCount": 1,
//!                   "sh:datatype": "xsd:string"}]}
//! ```
//!
//! Any other key is refused with `UnsupportedShape` naming it. The model also has focus nodes
//! chosen by `sh:targetNode` ([`Target::Node`]), which only the W3C test harness builds: documents
//! cannot express them (notes N1).

use std::collections::{BTreeMap, BTreeSet};

use oxrdf::{Literal, NamedNode, Quad, Subject, Term};
use serde_json::{Map, Value};

use crate::error::{ProtocolError, child, invalid, unsupported};

pub const SH: &str = "http://www.w3.org/ns/shacl#";
pub const XSD: &str = "http://www.w3.org/2001/XMLSchema#";
pub const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
pub const RDFS: &str = "http://www.w3.org/2000/01/rdf-schema#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const RDFS_SUBCLASS_OF: &str = "http://www.w3.org/2000/01/rdf-schema#subClassOf";

/// The default step budget of one validation (shape-budget beyond it): room for a 10,000-quad
/// graph against 20 shapes many times over, and a fixed bound on hostile ones.
pub const DEFAULT_SHAPE_BUDGET: u64 = 2_000_000;
/// The most node shapes one type may declare.
pub const MAX_SHAPES: usize = 64;
/// The most property shapes one shape may declare.
pub const MAX_PROPERTIES: usize = 64;
/// The deepest nesting of `sh:property` inside property shapes.
pub const MAX_NESTING: usize = 4;
/// The longest `sh:in` list.
pub const MAX_IN: usize = 256;

/// How a node shape picks its focus nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Every SHACL instance of the class (`rdf:type`/`rdfs:subClassOf*` in the data graph).
    Class(String),
    /// One node (`sh:targetNode`): test harness only, never from a document.
    Node(Term),
}

/// `sh:nodeKind` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Iri,
    BlankNode,
    Literal,
    BlankNodeOrIri,
    BlankNodeOrLiteral,
    IriOrLiteral,
}

impl NodeKind {
    /// The kind named by a SHACL IRI.
    pub fn from_iri(iri: &str) -> Option<NodeKind> {
        Some(match iri.strip_prefix(SH)? {
            "IRI" => NodeKind::Iri,
            "BlankNode" => NodeKind::BlankNode,
            "Literal" => NodeKind::Literal,
            "BlankNodeOrIRI" => NodeKind::BlankNodeOrIri,
            "BlankNodeOrLiteral" => NodeKind::BlankNodeOrLiteral,
            "IRIOrLiteral" => NodeKind::IriOrLiteral,
            _ => return None,
        })
    }

    fn matches(self, t: &Term) -> bool {
        let (iri, blank, lit) = match t {
            Term::NamedNode(_) => (true, false, false),
            Term::BlankNode(_) => (false, true, false),
            Term::Literal(_) => (false, false, true),
        };
        match self {
            NodeKind::Iri => iri,
            NodeKind::BlankNode => blank,
            NodeKind::Literal => lit,
            NodeKind::BlankNodeOrIri => blank || iri,
            NodeKind::BlankNodeOrLiteral => blank || lit,
            NodeKind::IriOrLiteral => iri || lit,
        }
    }
}

/// The value constraints a node or property shape may carry, and its nested property shapes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Constraints {
    pub datatype: Vec<String>,
    pub class: Vec<String>,
    pub node_kind: Vec<NodeKind>,
    pub in_list: Option<Vec<Term>>,
    pub min_length: Option<u64>,
    pub max_length: Option<u64>,
    pub properties: Vec<PropertyShape>,
}

/// A property shape: the values of one predicate (`sh:path`) of each focus node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyShape {
    pub id: Option<String>,
    pub path: String,
    pub min_count: Option<u64>,
    pub max_count: Option<u64>,
    pub constraints: Constraints,
}

/// A node shape: its id, how it picks focus nodes, and its constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeShape {
    pub id: String,
    pub targets: Vec<Target>,
    pub constraints: Constraints,
}

/// The constraint component a result comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    MinCount,
    MaxCount,
    Datatype,
    Class,
    NodeKind,
    In,
    MinLength,
    MaxLength,
}

impl Component {
    /// The SHACL constraint component IRI.
    pub fn iri(self) -> String {
        let local = match self {
            Component::MinCount => "MinCountConstraintComponent",
            Component::MaxCount => "MaxCountConstraintComponent",
            Component::Datatype => "DatatypeConstraintComponent",
            Component::Class => "ClassConstraintComponent",
            Component::NodeKind => "NodeKindConstraintComponent",
            Component::In => "InConstraintComponent",
            Component::MinLength => "MinLengthConstraintComponent",
            Component::MaxLength => "MaxLengthConstraintComponent",
        };
        format!("{SH}{local}")
    }
}

/// One validation result (a violation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeResult {
    pub focus: Term,
    /// The declared node shape the result belongs to (what refusals name).
    pub node_shape: String,
    /// The shape whose constraint failed: the property shape's id, or the node shape's.
    pub source_shape: Option<String>,
    pub path: Option<String>,
    pub component: Component,
}

/// Why validation did not pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShapeError {
    /// The graph violates the node shape `shape` (rule `shape-violation`).
    #[error("shape {shape} violated")]
    Violation { shape: String },
    /// Validation needed more steps than its budget (rule `shape-budget`).
    #[error("shape validation exceeded its budget")]
    Budget,
}

/// A type's shapes and the step budget their validation runs under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shapes {
    pub shapes: Vec<NodeShape>,
    pub budget: u64,
}

// --- the data graph ---------------------------------------------------------------------------

fn key(t: &Term) -> String {
    t.to_string()
}

fn subject_term(s: &Subject) -> Term {
    match s {
        Subject::NamedNode(n) => Term::NamedNode(n.clone()),
        Subject::BlankNode(b) => Term::BlankNode(b.clone()),
        #[allow(unreachable_patterns)]
        _ => Term::NamedNode(NamedNode::new_unchecked("urn:cz:unsupported-subject")),
    }
}

/// The data graph: the union of the dataset's graphs, indexed by subject.
struct Graph {
    /// subject key → (predicate IRI, object) in dataset order.
    out: BTreeMap<String, Vec<(String, Term)>>,
    /// class IRI → its instances by `rdf:type`, in dataset order.
    typed: BTreeMap<String, Vec<Term>>,
    /// class IRI → the IRIs declared `rdfs:subClassOf` it.
    subclasses: BTreeMap<String, Vec<String>>,
}

/// The step counter of one validation.
struct Steps {
    left: u64,
}

impl Steps {
    fn take(&mut self, n: u64) -> Result<(), ShapeError> {
        self.left = self.left.checked_sub(n).ok_or(ShapeError::Budget)?;
        Ok(())
    }
}

impl Graph {
    fn index(quads: &[Quad], steps: &mut Steps) -> Result<Graph, ShapeError> {
        let mut g = Graph {
            out: BTreeMap::new(),
            typed: BTreeMap::new(),
            subclasses: BTreeMap::new(),
        };
        let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
        for q in quads {
            steps.take(1)?;
            let s = subject_term(&q.subject);
            let p = q.predicate.as_str().to_string();
            if !seen.insert((key(&s), p.clone(), key(&q.object))) {
                continue;
            }
            if p == RDF_TYPE
                && let Term::NamedNode(c) = &q.object
            {
                g.typed
                    .entry(c.as_str().to_string())
                    .or_default()
                    .push(s.clone());
            }
            if p == RDFS_SUBCLASS_OF
                && let (Term::NamedNode(sub), Term::NamedNode(sup)) = (&s, &q.object)
            {
                g.subclasses
                    .entry(sup.as_str().to_string())
                    .or_default()
                    .push(sub.as_str().to_string());
            }
            g.out
                .entry(key(&s))
                .or_default()
                .push((p, q.object.clone()));
        }
        Ok(g)
    }

    fn values<'a>(&'a self, focus: &Term, path: &str) -> impl Iterator<Item = &'a Term> + 'a {
        let path = path.to_string();
        self.out
            .get(&key(focus))
            .into_iter()
            .flatten()
            .filter(move |(p, _)| *p == path)
            .map(|(_, o)| o)
    }

    /// Whether `node` is a SHACL instance of `class`: one of its `rdf:type`s reaches `class` by
    /// `rdfs:subClassOf*`.
    fn is_instance(&self, node: &Term, class: &str, steps: &mut Steps) -> Result<bool, ShapeError> {
        if matches!(node, Term::Literal(_)) {
            return Ok(false);
        }
        let mut todo: Vec<String> = Vec::new();
        for t in self.values(node, RDF_TYPE) {
            steps.take(1)?;
            if let Term::NamedNode(n) = t {
                todo.push(n.as_str().to_string());
            }
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(c) = todo.pop() {
            steps.take(1)?;
            if c == class {
                return Ok(true);
            }
            if !seen.insert(c.clone()) {
                continue;
            }
            let ct = Term::NamedNode(NamedNode::new_unchecked(c));
            for sup in self.values(&ct, RDFS_SUBCLASS_OF) {
                steps.take(1)?;
                if let Term::NamedNode(n) = sup {
                    todo.push(n.as_str().to_string());
                }
            }
        }
        Ok(false)
    }

    /// The SHACL instances of `class`, in dataset order, each once.
    fn instances(&self, class: &str, steps: &mut Steps) -> Result<Vec<Term>, ShapeError> {
        // Every class that reaches `class` by subClassOf*, walking the subclass index backwards.
        let mut classes: Vec<String> = vec![class.to_string()];
        let mut seen: BTreeSet<String> = classes.iter().cloned().collect();
        let mut i = 0;
        while let Some(c) = classes.get(i).cloned() {
            i += 1;
            steps.take(1)?;
            for sub in self.subclasses.get(&c).into_iter().flatten() {
                steps.take(1)?;
                if seen.insert(sub.clone()) {
                    classes.push(sub.clone());
                }
            }
        }
        let mut out = Vec::new();
        let mut once: BTreeSet<String> = BTreeSet::new();
        for c in &classes {
            for n in self.typed.get(c).into_iter().flatten() {
                steps.take(1)?;
                if once.insert(key(n)) {
                    out.push(n.clone());
                }
            }
        }
        Ok(out)
    }
}

// --- evaluation -------------------------------------------------------------------------------

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn signed_integer(s: &str) -> Option<(bool, &str)> {
    let (neg, d) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    digits(d).then_some((neg, d))
}

fn integer_in(s: &str, min: i128, max: i128) -> bool {
    match signed_integer(s) {
        Some((neg, d)) => {
            let d = d.trim_start_matches('0');
            if d.len() > 38 {
                return false;
            }
            let v: i128 = if d.is_empty() {
                0
            } else {
                match d.parse::<i128>() {
                    Ok(v) => v,
                    Err(_) => return false,
                }
            };
            let v = if neg { -v } else { v };
            v >= min && v <= max
        }
        None => false,
    }
}

fn decimal(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    match s.split_once('.') {
        Some((a, b)) => {
            (a.is_empty() || digits(a))
                && (b.is_empty() || digits(b))
                && !(a.is_empty() && b.is_empty())
        }
        None => digits(s),
    }
}

fn double(s: &str) -> bool {
    if matches!(s, "INF" | "+INF" | "-INF" | "NaN") {
        return true;
    }
    match s.split_once(['e', 'E']) {
        Some((m, e)) => decimal(m) && signed_integer(e).is_some(),
        None => decimal(s),
    }
}

fn two(s: &str, max: u32) -> Option<u32> {
    if s.len() != 2 || !digits(s) {
        return None;
    }
    s.parse::<u32>().ok().filter(|v| *v <= max)
}

fn timezone(s: &str) -> bool {
    if s.is_empty() || s == "Z" {
        return true;
    }
    let Some(rest) = s.strip_prefix(['+', '-']) else {
        return false;
    };
    match rest.split_once(':') {
        Some((h, m)) => two(h, 14).is_some() && two(m, 59).is_some(),
        None => false,
    }
}

fn date_part(s: &str) -> Option<&str> {
    let body = s.strip_prefix('-').unwrap_or(s);
    let mut it = body.splitn(3, '-');
    let (y, m, rest) = (it.next()?, it.next()?, it.next()?);
    if y.len() < 4 || !digits(y) {
        return None;
    }
    let month = two(m, 12).filter(|m| *m >= 1)?;
    let d = rest.get(..2)?;
    let day = two(d, 31).filter(|d| *d >= 1)?;
    let max = match month {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (day <= max).then(|| rest.get(2..).unwrap_or(""))
}

fn time_part(s: &str) -> Option<&str> {
    let (h, rest) = (s.get(..2)?, s.get(2..)?);
    let rest = rest.strip_prefix(':')?;
    let (m, rest) = (rest.get(..2)?, rest.get(2..)?);
    let rest = rest.strip_prefix(':')?;
    let (sec, mut rest) = (rest.get(..2)?, rest.get(2..)?);
    two(h, 24)?;
    two(m, 59)?;
    two(sec, 59)?;
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = frac.get(n..)?;
    }
    Some(rest)
}

/// Whether `lex` is in the lexical space of the XSD datatype `dt` (types without a check pass).
fn well_formed(lex: &str, dt: &str) -> bool {
    let Some(local) = dt.strip_prefix(XSD) else {
        return true;
    };
    match local {
        "integer" => signed_integer(lex).is_some(),
        "long" => integer_in(lex, i128::from(i64::MIN), i128::from(i64::MAX)),
        "int" => integer_in(lex, i128::from(i32::MIN), i128::from(i32::MAX)),
        "short" => integer_in(lex, i128::from(i16::MIN), i128::from(i16::MAX)),
        "byte" => integer_in(lex, i128::from(i8::MIN), i128::from(i8::MAX)),
        "nonNegativeInteger" => integer_in(lex, 0, i128::MAX),
        "positiveInteger" => integer_in(lex, 1, i128::MAX),
        "nonPositiveInteger" => integer_in(lex, i128::MIN, 0),
        "negativeInteger" => integer_in(lex, i128::MIN, -1),
        "unsignedLong" => integer_in(lex, 0, i128::from(u64::MAX)),
        "unsignedInt" => integer_in(lex, 0, i128::from(u32::MAX)),
        "unsignedShort" => integer_in(lex, 0, i128::from(u16::MAX)),
        "unsignedByte" => integer_in(lex, 0, i128::from(u8::MAX)),
        "decimal" => decimal(lex),
        "double" | "float" => double(lex),
        "boolean" => matches!(lex, "true" | "false" | "1" | "0"),
        "date" => date_part(lex).is_some_and(timezone),
        "dateTime" => date_part(lex)
            .and_then(|r| r.strip_prefix('T'))
            .and_then(time_part)
            .is_some_and(timezone),
        _ => true,
    }
}

fn text_len(t: &Term) -> Option<u64> {
    let n = match t {
        Term::NamedNode(n) => n.as_str().chars().count(),
        Term::Literal(l) => l.value().chars().count(),
        Term::BlankNode(_) => return None,
    };
    u64::try_from(n).ok()
}

struct Eval<'a> {
    graph: &'a Graph,
    steps: Steps,
    results: Vec<ShapeResult>,
    stop_at_first: bool,
}

impl Eval<'_> {
    fn done(&self) -> bool {
        self.stop_at_first && !self.results.is_empty()
    }

    fn report(
        &mut self,
        focus: &Term,
        node_shape: &str,
        source: Option<&str>,
        path: Option<&str>,
        component: Component,
    ) {
        self.results.push(ShapeResult {
            focus: focus.clone(),
            node_shape: node_shape.to_string(),
            source_shape: source.map(str::to_string),
            path: path.map(str::to_string),
            component,
        });
    }

    /// The value constraints of `c` on `value` (the focus node of a node shape, or one value of a
    /// property shape), then its nested property shapes with `value` as focus node.
    fn value(
        &mut self,
        c: &Constraints,
        focus: &Term,
        value: &Term,
        node_shape: &str,
        source: Option<&str>,
        path: Option<&str>,
    ) -> Result<(), ShapeError> {
        for dt in &c.datatype {
            self.steps.take(1)?;
            let ok = matches!(value, Term::Literal(l) if l.datatype().as_str() == dt && well_formed(l.value(), dt));
            if !ok {
                self.report(focus, node_shape, source, path, Component::Datatype);
            }
        }
        for class in &c.class {
            self.steps.take(1)?;
            if !self.graph.is_instance(value, class, &mut self.steps)? {
                self.report(focus, node_shape, source, path, Component::Class);
            }
        }
        for k in &c.node_kind {
            self.steps.take(1)?;
            if !k.matches(value) {
                self.report(focus, node_shape, source, path, Component::NodeKind);
            }
        }
        if let Some(list) = &c.in_list {
            self.steps
                .take(u64::try_from(list.len()).unwrap_or(u64::MAX))?;
            if !list.contains(value) {
                self.report(focus, node_shape, source, path, Component::In);
            }
        }
        if let Some(min) = c.min_length {
            self.steps.take(1)?;
            if text_len(value).is_none_or(|n| n < min) {
                self.report(focus, node_shape, source, path, Component::MinLength);
            }
        }
        if let Some(max) = c.max_length {
            self.steps.take(1)?;
            if text_len(value).is_none_or(|n| n > max) {
                self.report(focus, node_shape, source, path, Component::MaxLength);
            }
        }
        for p in &c.properties {
            if self.done() {
                return Ok(());
            }
            self.property(p, value, node_shape)?;
        }
        Ok(())
    }

    fn property(
        &mut self,
        p: &PropertyShape,
        focus: &Term,
        node_shape: &str,
    ) -> Result<(), ShapeError> {
        let source = Some(p.id.as_deref().unwrap_or(node_shape));
        let values: Vec<Term> = self.graph.values(focus, &p.path).cloned().collect();
        self.steps
            .take(1 + u64::try_from(values.len()).unwrap_or(u64::MAX))?;
        let n = u64::try_from(values.len()).unwrap_or(u64::MAX);
        if p.min_count.is_some_and(|m| n < m) {
            self.report(
                focus,
                node_shape,
                source,
                Some(&p.path),
                Component::MinCount,
            );
        }
        if p.max_count.is_some_and(|m| n > m) {
            self.report(
                focus,
                node_shape,
                source,
                Some(&p.path),
                Component::MaxCount,
            );
        }
        for v in &values {
            if self.done() {
                return Ok(());
            }
            self.value(&p.constraints, focus, v, node_shape, source, Some(&p.path))?;
        }
        Ok(())
    }

    fn node_shape(&mut self, s: &NodeShape) -> Result<(), ShapeError> {
        let mut focus: Vec<Term> = Vec::new();
        let mut once: BTreeSet<String> = BTreeSet::new();
        for t in &s.targets {
            let found = match t {
                Target::Class(c) => self.graph.instances(c, &mut self.steps)?,
                Target::Node(n) => vec![n.clone()],
            };
            for f in found {
                if once.insert(key(&f)) {
                    focus.push(f);
                }
            }
        }
        for f in &focus {
            if self.done() {
                return Ok(());
            }
            self.steps.take(1)?;
            self.value(&s.constraints, f, f, &s.id, Some(&s.id), None)?;
        }
        Ok(())
    }
}

impl Shapes {
    /// The shapes with the default budget.
    pub fn new(shapes: Vec<NodeShape>) -> Shapes {
        Shapes {
            shapes,
            budget: DEFAULT_SHAPE_BUDGET,
        }
    }

    fn run(
        &self,
        quads: &[Quad],
        budget: u64,
        stop_at_first: bool,
    ) -> Result<Vec<ShapeResult>, ShapeError> {
        let mut steps = Steps { left: budget };
        let graph = Graph::index(quads, &mut steps)?;
        let mut e = Eval {
            graph: &graph,
            steps,
            results: Vec::new(),
            stop_at_first,
        };
        for s in &self.shapes {
            if e.done() {
                break;
            }
            e.node_shape(s)?;
        }
        Ok(e.results)
    }

    /// Validates the union of the dataset's graphs: the first violated node shape, or
    /// [`ShapeError::Budget`] when the steps run out first.
    // @tg: implements:: [[openspec:protocol-definitions#Shapes use a closed SHACL subset]]
    pub fn validate(&self, quads: &[Quad]) -> Result<(), ShapeError> {
        match self.run(quads, self.budget, true)?.into_iter().next() {
            Some(r) => Err(ShapeError::Violation {
                shape: r.node_shape,
            }),
            None => Ok(()),
        }
    }

    /// Validates a `cz-jsonld` dataset ([`Shapes::validate`]).
    pub fn validate_dataset(&self, dataset: &cz_jsonld::Dataset) -> Result<(), ShapeError> {
        self.validate(dataset.quads())
    }

    /// Every violation (a validation report without the conforming part), under `budget`.
    pub fn report(&self, quads: &[Quad], budget: u64) -> Result<Vec<ShapeResult>, ShapeError> {
        self.run(quads, budget, false)
    }
}

// --- parsing from a protocol document ---------------------------------------------------------

/// Expands the prefixes shapes may use (`sh:`, `xsd:`, `rdf:`, `rdfs:`, `schema:`); any other
/// value must already be an absolute IRI.
fn expand_iri(v: &str) -> Option<String> {
    for (p, ns) in [
        ("sh:", SH),
        ("xsd:", XSD),
        ("rdf:", RDF),
        ("rdfs:", RDFS),
        ("schema:", "https://schema.org/"),
    ] {
        if let Some(local) = v.strip_prefix(p) {
            return Some(format!("{ns}{local}"));
        }
    }
    let scheme_ok = v.split_once(':').is_some_and(|(s, rest)| {
        !rest.is_empty()
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    let clean = !v
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || "<>\"{}|\\^`".contains(c));
    (scheme_ok && clean && v.len() <= 2048 && NamedNode::new(v).is_ok()).then(|| v.to_string())
}

/// The name a key is reported under: `sh:` for SHACL IRIs.
fn feature_name(k: &str) -> String {
    match k.strip_prefix(SH) {
        Some(local) => format!("sh:{local}"),
        None => k.to_string(),
    }
}

fn iri_at(v: &Value, ptr: &str) -> Result<String, ProtocolError> {
    match v.as_str().and_then(expand_iri) {
        Some(i) => Ok(i),
        None => Err(invalid(ptr, "expected an absolute IRI")),
    }
}

fn iris_at(v: &Value, ptr: &str) -> Result<Vec<String>, ProtocolError> {
    match v {
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, x)| iri_at(x, &child(ptr, &i.to_string())))
            .collect(),
        x => Ok(vec![iri_at(x, ptr)?]),
    }
}

fn count_at(v: &Value, ptr: &str) -> Result<u64, ProtocolError> {
    v.as_u64()
        .ok_or_else(|| invalid(ptr, "expected a non-negative integer"))
}

fn literal_at(v: &Value, ptr: &str) -> Result<Term, ProtocolError> {
    let bad = || invalid(ptr, "expected a literal or {\"id\": IRI}");
    Ok(match v {
        Value::String(s) => Term::Literal(Literal::new_simple_literal(s)),
        Value::Bool(b) => Term::Literal(Literal::new_typed_literal(
            b.to_string(),
            NamedNode::new_unchecked(format!("{XSD}boolean")),
        )),
        Value::Number(n) if n.is_i64() || n.is_u64() => Term::Literal(Literal::new_typed_literal(
            n.to_string(),
            NamedNode::new_unchecked(format!("{XSD}integer")),
        )),
        Value::Object(o) => {
            if let Some(id) = o.get("id") {
                if o.len() != 1 {
                    return Err(bad());
                }
                Term::NamedNode(NamedNode::new_unchecked(iri_at(id, &child(ptr, "id"))?))
            } else {
                let lex = o.get("@value").and_then(Value::as_str).ok_or_else(bad)?;
                match (o.get("@type"), o.get("@language"), o.len()) {
                    (None, None, 1) => Term::Literal(Literal::new_simple_literal(lex)),
                    (Some(t), None, 2) => {
                        let dt = iri_at(t, &child(ptr, "@type"))?;
                        Term::Literal(Literal::new_typed_literal(
                            lex,
                            NamedNode::new_unchecked(dt),
                        ))
                    }
                    (None, Some(l), 2) => {
                        let tag = l.as_str().ok_or_else(bad)?;
                        Term::Literal(
                            Literal::new_language_tagged_literal(lex, tag).map_err(|_| bad())?,
                        )
                    }
                    _ => return Err(bad()),
                }
            }
        }
        _ => return Err(bad()),
    })
}

/// Parses the constraint keys of `o` into `c`; returns the keys it did not consume.
fn constraints(
    o: &Map<String, Value>,
    ptr: &str,
    depth: usize,
    c: &mut Constraints,
    extra: &[&str],
) -> Result<(), ProtocolError> {
    for (k, v) in o {
        let p = child(ptr, k);
        let name = match expand_iri(k) {
            Some(i) if i.starts_with(SH) => feature_name(&i),
            _ => k.clone(),
        };
        if extra.contains(&name.as_str()) {
            continue;
        }
        match name.as_str() {
            "sh:datatype" => c.datatype = iris_at(v, &p)?,
            "sh:class" => c.class = iris_at(v, &p)?,
            "sh:nodeKind" => {
                for (i, k) in iris_at(v, &p)?.iter().enumerate() {
                    let kind = NodeKind::from_iri(k)
                        .ok_or_else(|| invalid(child(&p, &i.to_string()), "unknown sh:nodeKind"))?;
                    c.node_kind.push(kind);
                }
            }
            "sh:in" => {
                let a = v
                    .as_array()
                    .ok_or_else(|| invalid(&p, "sh:in must be an array"))?;
                if a.len() > MAX_IN {
                    return Err(invalid(&p, format!("sh:in has more than {MAX_IN} values")));
                }
                c.in_list = Some(
                    a.iter()
                        .enumerate()
                        .map(|(i, x)| literal_at(x, &child(&p, &i.to_string())))
                        .collect::<Result<_, _>>()?,
                );
            }
            "sh:minLength" => c.min_length = Some(count_at(v, &p)?),
            "sh:maxLength" => c.max_length = Some(count_at(v, &p)?),
            "sh:property" => {
                if depth >= MAX_NESTING {
                    return Err(invalid(
                        &p,
                        format!("sh:property nested deeper than {MAX_NESTING}"),
                    ));
                }
                let items: Vec<&Value> = match v {
                    Value::Array(a) => a.iter().collect(),
                    x => vec![x],
                };
                if items.len() > MAX_PROPERTIES {
                    return Err(invalid(
                        &p,
                        format!("more than {MAX_PROPERTIES} property shapes"),
                    ));
                }
                for (i, x) in items.into_iter().enumerate() {
                    let ip = if v.is_array() {
                        child(&p, &i.to_string())
                    } else {
                        p.clone()
                    };
                    c.properties.push(property_shape(x, &ip, depth + 1)?);
                }
            }
            _ => return Err(unsupported(&p, name)),
        }
    }
    Ok(())
}

fn property_shape(v: &Value, ptr: &str, depth: usize) -> Result<PropertyShape, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "a property shape must be an object"))?;
    let mut id = None;
    let mut path = None;
    let mut min_count = None;
    let mut max_count = None;
    for (k, x) in o {
        let p = child(ptr, k);
        let name = match expand_iri(k) {
            Some(i) if i.starts_with(SH) => feature_name(&i),
            _ => k.clone(),
        };
        match name.as_str() {
            "id" => id = Some(iri_at(x, &p)?),
            "sh:path" => {
                path = Some(match x {
                    Value::String(_) => iri_at(x, &p)?,
                    Value::Object(m) => {
                        let inner = m
                            .keys()
                            .next()
                            .and_then(|k| expand_iri(k))
                            .map(|i| feature_name(&i))
                            .unwrap_or_else(|| "sh:path".to_string());
                        return Err(unsupported(&p, inner));
                    }
                    _ => return Err(unsupported(&p, "sh:path (sequence)")),
                })
            }
            "sh:minCount" => min_count = Some(count_at(x, &p)?),
            "sh:maxCount" => max_count = Some(count_at(x, &p)?),
            _ => {}
        }
    }
    let mut c = Constraints::default();
    constraints(
        o,
        ptr,
        depth,
        &mut c,
        &["id", "sh:path", "sh:minCount", "sh:maxCount"],
    )?;
    let path = path.ok_or_else(|| invalid(ptr, "a property shape needs sh:path"))?;
    Ok(PropertyShape {
        id,
        path,
        min_count,
        max_count,
        constraints: c,
    })
}

fn node_shape(v: &Value, ptr: &str) -> Result<NodeShape, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "a shape must be an object"))?;
    let id = match o.get("id") {
        Some(x) => iri_at(x, &child(ptr, "id"))?,
        None => return Err(invalid(ptr, "a shape needs an id")),
    };
    let mut targets = Vec::new();
    for (k, x) in o {
        if expand_iri(k).is_some_and(|i| i == format!("{SH}targetClass")) {
            for c in iris_at(x, &child(ptr, k))? {
                targets.push(Target::Class(c));
            }
        }
    }
    let mut c = Constraints::default();
    constraints(o, ptr, 0, &mut c, &["id", "sh:targetClass"])?;
    Ok(NodeShape {
        id,
        targets,
        constraints: c,
    })
}

/// Parses a type's `shapes` member: closed keys, refusing every feature outside the subset.
///
/// # Errors
///
/// `UnsupportedShape` naming the first feature outside the subset; `InvalidProtocol` for a
/// malformed shape or one over the limits.
pub fn parse_shapes(v: &Value, ptr: &str) -> Result<Shapes, ProtocolError> {
    let a = v
        .as_array()
        .ok_or_else(|| invalid(ptr, "shapes must be an array"))?;
    if a.len() > MAX_SHAPES {
        return Err(invalid(ptr, format!("more than {MAX_SHAPES} shapes")));
    }
    let mut ids = BTreeSet::new();
    let mut shapes = Vec::new();
    for (i, s) in a.iter().enumerate() {
        let p = child(ptr, &i.to_string());
        let shape = node_shape(s, &p)?;
        if !ids.insert(shape.id.clone()) {
            return Err(invalid(&p, format!("duplicate shape id {}", shape.id)));
        }
        shapes.push(shape);
    }
    Ok(Shapes::new(shapes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_lexical_spaces() {
        let i = format!("{XSD}integer");
        assert!(well_formed("42", &i) && well_formed("-0", &i) && !well_formed("aldi", &i));
        assert!(!well_formed("11.1", &i));
        assert!(well_formed("2014-09-01", &format!("{XSD}date")));
        assert!(!well_formed("2014-02-30", &format!("{XSD}date")));
        assert!(well_formed(
            "2011-01-01T10:00:00Z",
            &format!("{XSD}dateTime")
        ));
        assert!(!well_formed("2011-01-01", &format!("{XSD}dateTime")));
        assert!(well_formed("1.5E3", &format!("{XSD}double")));
        assert!(!well_formed("300", &format!("{XSD}byte")));
    }
}
