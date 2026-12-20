//! Candidate: `rdf-canon` 0.15.3. RDFC-1.0 over N-Quads, with `hndq_call_limit`.

use rdf_canon::{CanonicalizationError, CanonicalizationOptions};

pub enum Hash {
    Sha256,
    Sha384,
}

/// The parsed quads, or the parse error.
pub fn parse(nquads: &str) -> Result<Vec<oxrdf::Quad>, String> {
    oxttl::NQuadsParser::new()
        .for_slice(nquads.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("N-Quads: {e}"))
}

fn options(limit: Option<usize>) -> CanonicalizationOptions {
    CanonicalizationOptions {
        hndq_call_limit: limit,
    }
}

/// Canonical N-Quads; `Err("HndqCallLimitExceeded(n)")` past the limit.
pub fn canonicalize(nquads: &str, hash: Hash, limit: Option<usize>) -> Result<String, String> {
    let quads = parse(nquads)?;
    let o = options(limit);
    match hash {
        Hash::Sha256 => rdf_canon::canonicalize_quads_with::<sha2_010::Sha256>(&quads, &o),
        Hash::Sha384 => rdf_canon::canonicalize_quads_with::<sha2_010::Sha384>(&quads, &o),
    }
    .map_err(|e: CanonicalizationError| format!("{e:?}"))
}

/// The issued identifier map (input blank node label → canonical label), as the map tests expect.
pub fn issued(
    nquads: &str,
    hash: Hash,
    limit: Option<usize>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let quads = parse(nquads)?;
    let o = options(limit);
    let map = match hash {
        Hash::Sha256 => rdf_canon::issue_quads_with::<sha2_010::Sha256>(&quads, &o),
        Hash::Sha384 => rdf_canon::issue_quads_with::<sha2_010::Sha384>(&quads, &o),
    }
    .map_err(|e| format!("{e:?}"))?;
    Ok(map
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect())
}
