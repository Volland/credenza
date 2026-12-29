//! Install-time validation (protocol-definitions "Protocol documents are validated at install"):
//! every limit a parsed document must meet before it compiles. Parsing ([`crate::doc`]) already
//! refused unknown keywords, malformed members, more than 256 types and paths deeper than 8.

use cz_jsonld::{PROTOCOL_CONTEXT_V1, PinManifest};
use cz_model::Action;

use crate::doc::{MAX_DOC_BYTES, ProtocolDoc, RetentionDecl, TypeDecl, WhoDecl};
use crate::duration::parse_duration_ms;
use crate::error::{ProtocolError, child, invalid};
use crate::identity::canonical_bytes;

/// The shortest retention `ttl`: `PT1M`.
pub const MIN_RETENTION_MS: u64 = 60_000;
/// The longest retention `ttl`: `P100Y` (365-day years).
pub const MAX_RETENTION_MS: u64 = 100 * 365 * 86_400_000;
/// The shortest reply deadline: `PT1S`.
pub const MIN_RESPONSE_MS: u64 = 1_000;
/// The longest reply deadline: `P30D`.
pub const MAX_RESPONSE_MS: u64 = 30 * 86_400_000;
/// The default `maxSize` of a type's data: 1 MiB (record-ingest D11).
pub const DEFAULT_MAX_SIZE: u64 = 1 << 20;
/// The ceiling of any type's `maxSize`: 64 MiB (record-ingest D11).
pub const MAX_SIZE_CEILING: u64 = 64 << 20;

/// Whether `s` is an absolute URI: a scheme, `:`, and a non-empty rest without whitespace.
pub fn is_absolute_uri(s: &str) -> bool {
    s.len() <= 2048
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && s.split_once(':').is_some_and(|(scheme, rest)| {
            !rest.is_empty()
                && scheme
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        })
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let byte = s.get(2 * i..2 * i + 2)?;
        if byte.chars().any(|c| c.is_ascii_uppercase()) {
            return None;
        }
        *o = u8::from_str_radix(byte, 16).ok()?;
    }
    Some(out)
}

/// Whether some action rule of `t` lets a party other than the owner create (`until-ack` needs one).
fn others_may_create(t: &TypeDecl) -> bool {
    t.inbox_open || t.actions.iter().any(|r| r.can.contains(&Action::Create))
}

fn check_type(doc: &ProtocolDoc, t: &TypeDecl, pins: &PinManifest) -> Result<(), ProtocolError> {
    let path = t.path.join("/");
    match &t.data_formats {
        Some(f) if !f.is_empty() => {}
        _ => {
            return Err(invalid(
                &t.pointer,
                format!("type {path} declares no dataFormats"),
            ));
        }
    }
    for r in &t.actions {
        if let Some(of) = &r.of {
            let ancestor = of.len() < t.path.len() && t.path.starts_with(of);
            if !ancestor {
                return Err(invalid(
                    &r.pointer,
                    format!("of {} is not an ancestor of {path}", of.join("/")),
                ));
            }
        }
        if let Some(role) = &r.role
            && doc.type_at(role).is_none()
        {
            return Err(invalid(
                child(&r.pointer, "role"),
                format!("role {} is not a type", role.join("/")),
            ));
        }
        debug_assert!(r.who.is_some() || r.role.is_some());
        if r.who == Some(WhoDecl::Anyone) && r.of.is_some() {
            return Err(invalid(&r.pointer, "who anyone takes no of"));
        }
    }
    for (url, h) in &t.contexts {
        let p = child(&child(&t.pointer, "contexts"), url);
        let Some(hash) = hex32(h) else {
            return Err(invalid(p, "a context hash is 64 lowercase hex digits"));
        };
        match pins.get(url) {
            Some(pin) if *pin == hash => {}
            Some(_) => return Err(invalid(p, format!("context {url} does not match its pin"))),
            None => return Err(invalid(p, format!("context {url} is not pinned"))),
        }
    }
    match &t.retention {
        Some(RetentionDecl::Ttl(d)) => {
            let p = child(&t.pointer, "retention");
            match parse_duration_ms(d) {
                Some(ms) if (MIN_RETENTION_MS..=MAX_RETENTION_MS).contains(&ms) => {}
                Some(_) => {
                    return Err(invalid(
                        p,
                        format!("retention ttl {d} is outside PT1M to P100Y"),
                    ));
                }
                None => return Err(invalid(p, format!("retention ttl {d} is not a duration"))),
            }
        }
        Some(RetentionDecl::UntilAck) if !others_may_create(t) => {
            return Err(invalid(
                child(&t.pointer, "retention"),
                format!("retention until-ack on {path}, which only the owner may create"),
            ));
        }
        _ => {}
    }
    if let Some(r) = &t.response {
        let p = child(&t.pointer, "response");
        let is_child = r.path.len() == t.path.len() + 1 && r.path.starts_with(&t.path);
        if !is_child || doc.type_at(&r.path).is_none() {
            return Err(invalid(
                child(&p, "path"),
                format!(
                    "response path {} is not a child type of {path}",
                    r.path.join("/")
                ),
            ));
        }
        match parse_duration_ms(&r.ttl) {
            Some(ms) if (MIN_RESPONSE_MS..=MAX_RESPONSE_MS).contains(&ms) => {}
            _ => {
                return Err(invalid(
                    child(&p, "ttl"),
                    format!("response ttl {} is outside PT1S to P30D", r.ttl),
                ));
            }
        }
    }
    if t.max_size.is_some_and(|n| n > MAX_SIZE_CEILING) {
        return Err(invalid(
            child(&t.pointer, "maxSize"),
            format!("maxSize above the {MAX_SIZE_CEILING} ceiling"),
        ));
    }
    Ok(())
}

/// Validates a parsed document against every install limit, with contexts checked against
/// `pins` (the node's pin manifest).
///
/// # Errors
///
/// `InvalidProtocol { pointer, reason }` for the first failed limit.
// @tg: implements:: [[openspec:protocol-definitions#Protocol documents are validated at install]]
pub fn validate_with(doc: &ProtocolDoc, pins: &PinManifest) -> Result<(), ProtocolError> {
    match canonical_bytes(&doc.value) {
        Some(b) if b.len() <= MAX_DOC_BYTES => {}
        Some(b) => {
            return Err(invalid(
                "",
                format!("document is {} bytes, above {MAX_DOC_BYTES}", b.len()),
            ));
        }
        None => return Err(invalid("", "document has no canonical form")),
    }
    if doc.contexts.first().map(String::as_str) != Some(PROTOCOL_CONTEXT_V1) {
        return Err(invalid(
            "/@context",
            format!("the first @context must be {PROTOCOL_CONTEXT_V1}"),
        ));
    }
    for (i, c) in doc.contexts.iter().enumerate() {
        if pins.get(c).is_none() {
            return Err(invalid(
                child("/@context", &i.to_string()),
                format!("context {c} is not pinned"),
            ));
        }
    }
    if !is_absolute_uri(&doc.uri) {
        return Err(invalid("/uri", "uri must be an absolute URI"));
    }
    if let Some(s) = &doc.supersedes
        && (s.is_empty() || s.len() > 128)
    {
        return Err(invalid(
            "/supersedes",
            "supersedes must name a protocol hash",
        ));
    }
    if doc.types.is_empty() {
        return Err(invalid("/structure", "structure declares no type"));
    }
    for (i, p) in doc.allow_custody_change.iter().enumerate() {
        if doc.type_at(p).is_none() {
            return Err(invalid(
                child("/allowCustodyChange", &i.to_string()),
                format!("{} is not a type", p.join("/")),
            ));
        }
    }
    for t in &doc.types {
        check_type(doc, t, pins)?;
    }
    crate::named::check_queries(doc)?;
    Ok(())
}

/// [`validate_with`] the built-in pin manifest.
///
/// # Errors
///
/// As [`validate_with`].
pub fn validate(doc: &ProtocolDoc) -> Result<(), ProtocolError> {
    validate_with(doc, &PinManifest::builtin())
}
