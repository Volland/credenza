//! The closed SHACL subset (task 2.9): the vendored W3C core cases (`tests/shacl/`, restricted to
//! the subset; `sh:targetNode` is understood by this harness only, notes N1), unsupported
//! features at install, and the step budget. Named predicates (task 2.10) without a store.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::*;
use cz_protocol::predicates::Predicates;
use cz_protocol::shapes::{
    Constraints, NodeKind, NodeShape, PropertyShape, SH, ShapeError, ShapeResult, Shapes, Target,
};
use cz_protocol::{PredicateError, ProtocolError};
use oxrdf::{GraphName, Literal, NamedNode, Quad, Subject, Term, Triple};
use serde_json::json;

const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const RDFS: &str = "http://www.w3.org/2000/01/rdf-schema#";
const MF: &str = "http://www.w3.org/2001/sw/DataAccess/tests/test-manifest#";
const SHT: &str = "http://www.w3.org/ns/shacl-test#";

// --- a tiny RDF graph view for the harness --------------------------------------------------------

struct G {
    triples: Vec<Triple>,
}

fn subj(t: &Term) -> Option<Subject> {
    match t {
        Term::NamedNode(n) => Some(Subject::NamedNode(n.clone())),
        Term::BlankNode(b) => Some(Subject::BlankNode(b.clone())),
        _ => None,
    }
}

impl G {
    fn objects(&self, s: &Term, p: &str) -> Vec<Term> {
        let Some(s) = subj(s) else { return vec![] };
        self.triples
            .iter()
            .filter(|t| t.subject == s && t.predicate.as_str() == p)
            .map(|t| t.object.clone())
            .collect()
    }
    fn one(&self, s: &Term, p: &str) -> Option<Term> {
        self.objects(s, p).into_iter().next()
    }
    fn subjects(&self, p: &str, o: &Term) -> Vec<Term> {
        self.triples
            .iter()
            .filter(|t| t.predicate.as_str() == p && t.object == *o)
            .map(|t| match &t.subject {
                Subject::NamedNode(n) => Term::NamedNode(n.clone()),
                Subject::BlankNode(b) => Term::BlankNode(b.clone()),
                #[allow(unreachable_patterns)]
                _ => unreachable!(),
            })
            .collect()
    }
    fn list(&self, head: &Term) -> Vec<Term> {
        let mut out = vec![];
        let mut cur = head.clone();
        while cur != Term::NamedNode(NamedNode::new_unchecked(format!("{RDF}nil"))) {
            out.push(self.one(&cur, &format!("{RDF}first")).unwrap());
            cur = self.one(&cur, &format!("{RDF}rest")).unwrap();
        }
        out
    }
}

fn iri(s: &str) -> Term {
    Term::NamedNode(NamedNode::new(s).unwrap())
}

fn iri_str(t: &Term) -> String {
    match t {
        Term::NamedNode(n) => n.as_str().to_string(),
        other => panic!("expected an IRI, got {other}"),
    }
}

fn int(t: &Term) -> u64 {
    match t {
        Term::Literal(l) => l.value().parse().unwrap(),
        other => panic!("expected an integer, got {other}"),
    }
}

fn shape_id(t: &Term) -> String {
    match t {
        Term::NamedNode(n) => n.as_str().to_string(),
        Term::BlankNode(b) => format!("_:{}", b.as_str()),
        other => panic!("{other}"),
    }
}

fn constraints(g: &G, s: &Term) -> Constraints {
    let sh = |l: &str| format!("{SH}{l}");
    Constraints {
        datatype: g.objects(s, &sh("datatype")).iter().map(iri_str).collect(),
        class: g.objects(s, &sh("class")).iter().map(iri_str).collect(),
        node_kind: g
            .objects(s, &sh("nodeKind"))
            .iter()
            .map(|k| NodeKind::from_iri(&iri_str(k)).unwrap())
            .collect(),
        in_list: g.one(s, &sh("in")).map(|h| g.list(&h)),
        min_length: g.one(s, &sh("minLength")).map(|t| int(&t)),
        max_length: g.one(s, &sh("maxLength")).map(|t| int(&t)),
        properties: g
            .objects(s, &sh("property"))
            .iter()
            .map(|p| property(g, p))
            .collect(),
    }
}

fn property(g: &G, p: &Term) -> PropertyShape {
    let sh = |l: &str| format!("{SH}{l}");
    PropertyShape {
        // Blank property shapes get their label, so results keep them apart.
        id: Some(shape_id(p)),
        path: iri_str(&g.one(p, &sh("path")).unwrap()),
        min_count: g.one(p, &sh("minCount")).map(|t| int(&t)),
        max_count: g.one(p, &sh("maxCount")).map(|t| int(&t)),
        constraints: constraints(g, p),
    }
}

/// The node shapes of a shapes graph in the closed subset.
fn shapes_of(g: &G) -> Shapes {
    let sh = |l: &str| format!("{SH}{l}");
    let mut ids: Vec<Term> = g.subjects(&format!("{RDF}type"), &iri(&sh("NodeShape")));
    ids.sort_by_key(shape_id);
    ids.dedup();
    let shapes = ids
        .iter()
        .map(|s| {
            let mut targets: Vec<Target> = g
                .objects(s, &sh("targetClass"))
                .iter()
                .map(|c| Target::Class(iri_str(c)))
                .collect();
            targets.extend(
                g.objects(s, &sh("targetNode"))
                    .into_iter()
                    .map(Target::Node),
            );
            if g.objects(s, &format!("{RDF}type"))
                .contains(&iri(&format!("{RDFS}Class")))
            {
                targets.push(Target::Class(iri_str(s)));
            }
            NodeShape {
                id: shape_id(s),
                targets,
                constraints: constraints(g, s),
            }
        })
        .collect();
    Shapes::new(shapes)
}

/// `(focus, component, path, source shape when an IRI)`.
type Row = (String, String, Option<String>, Option<String>);

fn row_of(r: &ShapeResult) -> Row {
    (
        r.focus.to_string(),
        r.component.iri(),
        r.path.clone(),
        r.source_shape.clone().filter(|s| !s.starts_with("_:")),
    )
}

fn suite_files() -> Vec<PathBuf> {
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "ttl") {
                out.push(p);
            }
        }
    }
    let mut out = vec![];
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/shacl/core"),
        &mut out,
    );
    out.sort();
    out
}

/// Every vendored W3C core case: conformance and the set of results agree with the manifest.
#[test]
fn shapes_w3c_core_subset() {
    let files = suite_files();
    assert!(files.len() >= 20, "vendored cases: {}", files.len());
    let mut failures = vec![];
    for f in &files {
        let rel = f.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
        let base = format!("urn:x-shacl:{}", rel.display());
        let triples: Vec<Triple> = oxttl::TurtleParser::new()
            .with_base_iri(base.clone())
            .unwrap()
            .for_slice(&std::fs::read(f).unwrap())
            .collect::<Result<_, _>>()
            .unwrap();
        let g = G { triples };
        let quads: Vec<Quad> = g
            .triples
            .iter()
            .map(|t| {
                Quad::new(
                    t.subject.clone(),
                    t.predicate.clone(),
                    t.object.clone(),
                    GraphName::DefaultGraph,
                )
            })
            .collect();
        let shapes = shapes_of(&g);
        let got = shapes.report(&quads, 1_000_000).unwrap();
        // The expected report.
        let manifest = iri(&base);
        let entry = g.list(&g.one(&manifest, &format!("{MF}entries")).unwrap())[0].clone();
        assert_eq!(
            g.one(&entry, &format!("{RDF}type")),
            Some(iri(&format!("{SHT}Validate")))
        );
        let report = g.one(&entry, &format!("{MF}result")).unwrap();
        let conforms = match g.one(&report, &format!("{SH}conforms")).unwrap() {
            Term::Literal(l) => l.value() == "true",
            other => panic!("{other}"),
        };
        let want: BTreeSet<Row> = g
            .objects(&report, &format!("{SH}result"))
            .iter()
            .map(|r| {
                (
                    g.one(r, &format!("{SH}focusNode")).unwrap().to_string(),
                    iri_str(&g.one(r, &format!("{SH}sourceConstraintComponent")).unwrap()),
                    g.one(r, &format!("{SH}resultPath")).map(|p| iri_str(&p)),
                    g.one(r, &format!("{SH}sourceShape"))
                        .filter(|s| matches!(s, Term::NamedNode(_)))
                        .map(|s| iri_str(&s)),
                )
            })
            .collect();
        let got_rows: BTreeSet<Row> = got.iter().map(row_of).collect();
        if conforms != got.is_empty() || want != got_rows {
            failures.push(format!(
                "{}: conforms {conforms}, want {want:#?}, got {got_rows:#?}",
                rel.display()
            ));
        }
        // `validate` agrees: the first violation names a node shape of the report.
        match shapes.validate(&quads) {
            Ok(()) => assert!(conforms, "{}", rel.display()),
            Err(ShapeError::Violation { shape }) => {
                assert!(
                    got.iter().any(|r| r.node_shape == shape),
                    "{}",
                    rel.display()
                );
            }
            Err(ShapeError::Budget) => panic!("{}: budget", rel.display()),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// --- install-time features ---------------------------------------------------------------------

fn with_shapes(shapes: serde_json::Value) -> serde_json::Value {
    doc(
        "https://example.org/people",
        json!({"person": {
            "$actions": [],
            "dataFormats": ["application/ld+json"],
            "shapes": shapes,
        }}),
    )
}

fn unsupported(shapes: serde_json::Value) -> (String, String) {
    match rejected(&with_shapes(shapes)) {
        ProtocolError::UnsupportedShape(u) => (u.pointer, u.feature),
        other => panic!("expected UnsupportedShape, got {other:?}"),
    }
}

#[test]
fn shapes_unsupported_features_are_named() {
    let person = |extra: serde_json::Value| {
        let mut s = json!({"id": "https://example.org/s", "sh:targetClass": "schema:Person"});
        for (k, v) in extra.as_object().unwrap() {
            s[k] = v.clone();
        }
        json!([s])
    };
    for feature in [
        "sh:pattern",
        "sh:or",
        "sh:sparql",
        "sh:closed",
        "sh:equals",
        "sh:hasValue",
        "sh:minInclusive",
        "sh:qualifiedValueShape",
        "sh:targetNode",
        "sh:targetSubjectsOf",
    ] {
        let (_, named) = unsupported(person(json!({ feature: "x" })));
        assert_eq!(named, feature);
    }
    // Inside a property shape, and the full SHACL IRI form.
    let (pointer, named) = unsupported(json!([{
        "id": "https://example.org/s",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": "schema:name", "http://www.w3.org/ns/shacl#uniqueLang": true}],
    }]));
    assert_eq!(named, "sh:uniqueLang");
    assert_eq!(
        pointer,
        "/structure/person/shapes/0/sh:property/0/http:~1~1www.w3.org~1ns~1shacl#uniqueLang"
    );
    // Complex paths.
    let (_, named) = unsupported(json!([{
        "id": "https://example.org/s",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": {"sh:inversePath": "schema:knows"}}],
    }]));
    assert_eq!(named, "sh:inversePath");
    let (_, named) = unsupported(json!([{
        "id": "https://example.org/s",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": ["schema:knows", "schema:name"]}],
    }]));
    assert!(named.starts_with("sh:path"), "{named}");
}

// --- budget ------------------------------------------------------------------------------------

fn nn(s: String) -> NamedNode {
    NamedNode::new(s).unwrap()
}

/// 10,000 quads: 2,000 people with four properties each, plus types.
fn big_graph() -> Vec<Quad> {
    let mut q = vec![];
    for i in 0..2_000 {
        let s = nn(format!("urn:example:p{i}"));
        q.push(Quad::new(
            s.clone(),
            nn(format!("{RDF}type")),
            nn("https://schema.org/Person".into()),
            GraphName::DefaultGraph,
        ));
        for p in ["name", "email", "telephone", "jobTitle"] {
            q.push(Quad::new(
                s.clone(),
                nn(format!("https://schema.org/{p}")),
                Literal::new_simple_literal(format!("{p} {i}")),
                GraphName::DefaultGraph,
            ));
        }
    }
    assert_eq!(q.len(), 10_000);
    q
}

fn twenty_shapes() -> Shapes {
    let shapes = (0..20)
        .map(|i| NodeShape {
            id: format!("https://example.org/shapes/s{i}"),
            targets: vec![Target::Class("https://schema.org/Person".into())],
            constraints: Constraints {
                properties: ["name", "email", "telephone", "jobTitle"]
                    .iter()
                    .map(|p| PropertyShape {
                        id: None,
                        path: format!("https://schema.org/{p}"),
                        min_count: Some(1),
                        max_count: Some(1),
                        constraints: Constraints {
                            datatype: vec!["http://www.w3.org/2001/XMLSchema#string".into()],
                            max_length: Some(64),
                            ..Constraints::default()
                        },
                    })
                    .collect(),
                ..Constraints::default()
            },
        })
        .collect();
    Shapes::new(shapes)
}

// @tg: verifies:: [[openspec:protocol-definitions#Shapes use a closed SHACL subset#Validation is bounded]]
#[test]
fn shapes_validation_is_bounded() {
    let q = big_graph();
    let shapes = twenty_shapes();
    // Within the default ingest budget, the graph conforms.
    let t = std::time::Instant::now();
    assert_eq!(shapes.validate(&q), Ok(()));
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    // With a smaller budget the same work is refused, never run unbounded.
    let tight = Shapes {
        budget: 50_000,
        ..shapes
    };
    assert_eq!(tight.validate(&q), Err(ShapeError::Budget));
}

#[test]
fn shapes_report_names_the_violated_shape() {
    let mut q = big_graph();
    // p0 loses its name.
    q.retain(|x| {
        !(x.subject.to_string() == "<urn:example:p0>"
            && x.predicate.as_str() == "https://schema.org/name")
    });
    let shapes = twenty_shapes();
    assert_eq!(
        shapes.validate(&q),
        Err(ShapeError::Violation {
            shape: "https://example.org/shapes/s0".into()
        })
    );
}

// --- 2.10 predicates without a store ---------------------------------------------------------------

fn preds(v: serde_json::Value) -> Result<Predicates, ProtocolError> {
    cz_protocol::predicates::parse_predicates(&v, "/predicates")
}

fn triple(s: &str, p: &str, o: Term) -> Quad {
    Quad::new(nn(s.into()), nn(p.into()), o, GraphName::DefaultGraph)
}

#[test]
fn predicates_union_of_conjunctions() {
    let p = preds(json!({
        "accredited": {"subject": "?a", "union": [
            {"where": [
                {"s": "?c", "p": "https://example.org/v#subject", "o": "?a"},
                {"s": "?c", "p": "https://example.org/v#status", "o": {"@value": "active"}},
            ]},
            {"where": [{"s": "?a", "p": "https://example.org/v#root", "o": {"@value": "true", "@type": "http://www.w3.org/2001/XMLSchema#boolean"}}]},
        ]},
        "trustedIssuer": {"subject": "?a", "union": [
            {"where": [{"predicate": "accredited", "arg": "?a"}]},
        ]},
    }))
    .unwrap();
    let q = vec![
        triple(
            "urn:c1",
            "https://example.org/v#subject",
            iri("did:example:a"),
        ),
        triple(
            "urn:c1",
            "https://example.org/v#status",
            Term::Literal(Literal::new_simple_literal("active")),
        ),
        triple(
            "urn:c2",
            "https://example.org/v#subject",
            iri("did:example:b"),
        ),
        triple(
            "urn:c2",
            "https://example.org/v#status",
            Term::Literal(Literal::new_simple_literal("revoked")),
        ),
        triple(
            "did:example:r",
            "https://example.org/v#root",
            Term::Literal(Literal::new_typed_literal(
                "true",
                nn("http://www.w3.org/2001/XMLSchema#boolean".into()),
            )),
        ),
    ];
    let facts = p.eval(&q, 1_000_000).unwrap();
    let has = |n: &str, v: &str| facts.contains(&(n.to_string(), v.to_string()));
    assert!(has("accredited", "did:example:a"));
    assert!(has("accredited", "did:example:r"));
    assert!(has("trustedIssuer", "did:example:a"));
    assert!(has("trustedIssuer", "did:example:r"));
    assert!(!has("accredited", "did:example:b"));
    assert_eq!(facts.len(), 4);
}

#[test]
fn predicates_are_bounded() {
    let p = preds(json!({"linked": {"subject": "?a", "union": [{"where": [
        {"s": "?a", "p": "https://example.org/v#k", "o": "?b"},
        {"s": "?b", "p": "https://example.org/v#k", "o": "?c"},
        {"s": "?c", "p": "https://example.org/v#k", "o": "?d"},
    ]}]}}))
    .unwrap();
    let q: Vec<Quad> = (0..300)
        .flat_map(|i| {
            (0..10).map(move |j| {
                triple(
                    &format!("did:example:{i}"),
                    "https://example.org/v#k",
                    iri(&format!("did:example:{}", (i + j) % 300)),
                )
            })
        })
        .collect();
    assert_eq!(p.eval(&q, 10_000), Err(PredicateError::Budget));
    assert!(p.eval(&q, 100_000_000).is_ok());
}

#[test]
fn predicates_reject_recursion_negation_and_size() {
    let reason = |e: ProtocolError| match e {
        ProtocolError::Invalid(i) => i.reason,
        other => panic!("{other:?}"),
    };
    let r = reason(
        preds(json!({"p": {"subject": "?a", "union": [{"where": [{"predicate": "p", "arg": "?a"}]}]}}))
            .unwrap_err(),
    );
    assert!(r.contains("recursion"), "{r}");
    let r = reason(
        preds(json!({"p": {"subject": "?a", "union": [{"where": [
            {"s": "?a", "p": "https://example.org/v#k", "o": "?b"},
            {"not": {"s": "?a", "p": "https://example.org/v#x", "o": "?b"}},
        ]}]}}))
        .unwrap_err(),
    );
    assert!(r.contains("negation"), "{r}");
    let nine: Vec<serde_json::Value> = (0..9)
        .map(|i| json!({"where": [{"s": "?a", "p": format!("https://example.org/v#k{i}"), "o": "?b"}]}))
        .collect();
    let r = reason(preds(json!({"p": {"subject": "?a", "union": nine}})).unwrap_err());
    assert!(r.contains('8'), "{r}");
    let r = reason(
        preds(json!({"p": {"subject": "?a", "union": [{"where": [{"predicate": "q", "arg": "?a"}]}]}}))
            .unwrap_err(),
    );
    assert!(r.contains("undeclared"), "{r}");
}
