//! Candidate: `json-ld` 0.21.4 (+ `rdf-types` 0.22.5). Expansion and to-RDF over an in-memory map
//! loader: the only documents it can load are the ones handed to it (pinned contexts).

pub use json_ld;
pub use rdf_types;

use json_ld::syntax::Parse as _;
use json_ld::{JsonLdProcessor as _, RemoteDocument};
use std::collections::BTreeMap;

pub type Contexts = BTreeMap<iref::IriBuf, RemoteDocument>;

/// A map loader from `(url, bytes)` pairs.
pub fn contexts(docs: &[(&str, &str)]) -> Result<Contexts, String> {
    let mut map = Contexts::new();
    for (url, text) in docs {
        let iri = iref::IriBuf::new((*url).to_owned()).map_err(|e| format!("{e:?}"))?;
        let (json, _) = json_ld::syntax::Value::parse_str(text).map_err(|e| format!("{e:?}"))?;
        map.insert(iri.clone(), RemoteDocument::new(Some(iri), None, json));
    }
    Ok(map)
}

/// JSON-LD document to N-Quads (blank nodes `_:b0`, `_:b1`, …), not canonicalized.
pub fn to_nquads(doc: &str, contexts: &Contexts) -> Result<String, String> {
    let (json, _) = json_ld::syntax::Value::parse_str(doc).map_err(|e| format!("{e:?}"))?;
    let remote = RemoteDocument::new(None, None, json);
    let mut generator = rdf_types::generator::Blank::new_with_prefix("b".to_owned());
    let mut rdf = pollster::block_on(remote.to_rdf(&mut generator, contexts))
        .map_err(|e| format!("{}", e.code().as_str()))?;
    let mut out = String::new();
    for q in rdf.cloned_quads() {
        use rdf_types::RdfDisplay as _;
        out.push_str(&q.rdf_display().to_string());
        out.push_str(" .\n");
    }
    Ok(out)
}
