//! Candidate: `ssi-rdf` 0.1.1 (URDNA2015, the algorithm RDFC-1.0 standardized). It has no HNDQ
//! call bound: a poison dataset runs to completion or exhausts the host.

use rdf_types::{BlankIdBuf, Id, Literal, LiteralType, Object, Quad};

fn id(s: oxrdf::SubjectRef<'_>) -> Result<Id, String> {
    match s {
        oxrdf::SubjectRef::NamedNode(n) => iri(n.as_str()).map(Id::Iri),
        oxrdf::SubjectRef::BlankNode(b) => blank(b.as_str()).map(Id::Blank),
        #[allow(unreachable_patterns)]
        _ => Err("quoted triples are not supported".into()),
    }
}

fn iri(s: &str) -> Result<iref::IriBuf, String> {
    iref::IriBuf::new(s.to_owned()).map_err(|e| format!("{e:?}"))
}

fn blank(s: &str) -> Result<BlankIdBuf, String> {
    BlankIdBuf::new(format!("_:{s}")).map_err(|e| format!("{e:?}"))
}

fn lexical(q: &oxrdf::Quad) -> Result<rdf_types::LexicalQuad, String> {
    let object = match q.object.as_ref() {
        oxrdf::TermRef::NamedNode(n) => Object::Id(Id::Iri(iri(n.as_str())?)),
        oxrdf::TermRef::BlankNode(b) => Object::Id(Id::Blank(blank(b.as_str())?)),
        oxrdf::TermRef::Literal(l) => {
            let type_ = match l.language() {
                Some(lang) => LiteralType::LangString(
                    langtag::LangTagBuf::new(lang.to_owned()).map_err(|e| format!("{e:?}"))?,
                ),
                None => LiteralType::Any(iri(l.datatype().as_str())?),
            };
            Object::Literal(Literal::new(l.value().to_owned(), type_))
        }
        #[allow(unreachable_patterns)]
        _ => return Err("quoted triples are not supported".into()),
    };
    let graph = match q.graph_name.as_ref() {
        oxrdf::GraphNameRef::DefaultGraph => None,
        oxrdf::GraphNameRef::NamedNode(n) => Some(Id::Iri(iri(n.as_str())?)),
        oxrdf::GraphNameRef::BlankNode(b) => Some(Id::Blank(blank(b.as_str())?)),
    };
    Ok(Quad(
        id(q.subject.as_ref())?,
        iri(q.predicate.as_str())?,
        object,
        graph,
    ))
}

/// Canonical N-Quads (SHA-256 only: the crate fixes the hash).
pub fn canonicalize(nquads: &str) -> Result<String, String> {
    let quads: Vec<oxrdf::Quad> = oxttl::NQuadsParser::new()
        .for_slice(nquads.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("N-Quads: {e}"))?;
    let lexical: Vec<rdf_types::LexicalQuad> =
        quads.iter().map(lexical).collect::<Result<_, _>>()?;
    let refs: Vec<_> = lexical.iter().map(|q| q.as_lexical_quad_ref()).collect();
    Ok(ssi_rdf::urdna2015::normalize(refs.into_iter()).into_nquads())
}
