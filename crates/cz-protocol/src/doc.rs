//! Protocol documents: a closed JSON-LD document under `urn:credenza:context:protocol:v1`.
//!
//! ```json
//! {"@context": "urn:credenza:context:protocol:v1",
//!  "type": "CredenzaProtocol",
//!  "uri": "https://example.org/chat",
//!  "supersedes": "z…",                         // optional: the version this one retires
//!  "allowCustodyChange": ["notes"],            // optional: owner→node custody moves allowed
//!  "structure": {
//!    "thread": {
//!      "$actions": [{"who": "anyone", "can": ["create"]}],
//!      "dataFormats": ["application/json"],
//!      "custody": "owner", "retention": {"ttl": "P30D"}, "inbox": "open",
//!      "response": {"path": "thread/reply", "ttl": "PT1H"},
//!      "contexts": {"https://…": "<sha-256 hex>"}, "shapes": [ … ], "maxSize": 65536,
//!      "allowUnverified": false, "requiredStrength": "classical",
//!      "reply": { "$actions": [{"who": "author", "of": "thread", "can": ["create"]}], … }
//!    }
//!  },
//!  "predicates": { … },
//!  "queries": {"byCity": {"template": "SELECT ?s WHERE { ?s <…> $city }", "params": ["city"],
//!              "maxRows": 100, "maxSteps": 10000, "maxBindings": 1000}},   // optional (M3)
//!  "proof": { … }}                             // optional, outside the hash
//! ```
//!
//! A type's members are its declarations (`$actions` and the bare keywords above) and its child
//! types (any other key matching `[A-Za-z][A-Za-z0-9_-]*`); any other `$`- or `@`-key is an
//! unknown keyword. Paths in `of`, `role`, `response.path` and `allowCustodyChange` are type
//! names joined by `/` from the root.

use std::collections::BTreeMap;

use cz_model::{Action, Custody, Strength};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::error::{ProtocolError, child, invalid};
use crate::predicates::{Predicates, parse_predicates};
use crate::shapes::{Shapes, parse_shapes};

/// The largest document, in bytes.
pub const MAX_DOC_BYTES: usize = 256 * 1024;
/// The most types a document declares.
pub const MAX_TYPES: usize = 256;
/// The deepest type path, in segments.
pub const MAX_TYPE_DEPTH: usize = 8;
/// The document `type`.
pub const PROTOCOL_TYPE: &str = "CredenzaProtocol";

/// Who an action rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhoDecl {
    Anyone,
    Author,
    Recipient,
}

/// One `$actions` rule: `{who, of?, can}` or `{role, can}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDecl {
    pub pointer: String,
    pub who: Option<WhoDecl>,
    pub of: Option<Vec<String>>,
    pub role: Option<Vec<String>>,
    pub can: Vec<Action>,
}

/// A type's `retention`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetentionDecl {
    Forever,
    Ttl(String),
    UntilAck,
}

/// A type's `response`: the child type replies are written as, and the reply deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseDecl {
    pub path: Vec<String>,
    pub ttl: String,
}

/// One type of the structure, with its path and declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDecl {
    pub path: Vec<String>,
    pub pointer: String,
    pub actions: Vec<ActionDecl>,
    pub data_formats: Option<Vec<String>>,
    /// Context URL → lowercase hex SHA-256 of its bytes.
    pub contexts: Vec<(String, String)>,
    pub custody: Option<Custody>,
    pub retention: Option<RetentionDecl>,
    pub inbox_open: bool,
    pub response: Option<ResponseDecl>,
    pub shapes: Option<Shapes>,
    pub max_size: Option<u64>,
    pub allow_unverified: bool,
    pub required_strength: Option<Strength>,
}

/// A named query as declared: its template and budgets. A missing budget parses (`None`) and is
/// refused at install, naming the query (m3-named-queries task 5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryDecl {
    pub id: String,
    pub pointer: String,
    pub template: String,
    pub params: Vec<String>,
    pub max_rows: Option<u64>,
    pub max_steps: Option<u64>,
    pub max_bindings: Option<u64>,
}

/// A parsed protocol document. Closed: every member is known, or parsing fails with a pointer.
#[derive(Debug, Clone, PartialEq)]
pub struct ProtocolDoc {
    pub contexts: Vec<String>,
    pub uri: String,
    pub supersedes: Option<String>,
    pub allow_custody_change: Vec<Vec<String>>,
    /// Every type, parents before children, siblings in key order.
    pub types: Vec<TypeDecl>,
    pub predicates: Predicates,
    /// The named queries, by id.
    pub queries: Vec<QueryDecl>,
    /// The document as given (its `proof` included).
    pub value: Value,
}

/// The keywords a type may carry beside its child types.
pub const TYPE_KEYWORDS: [&str; 11] = [
    "$actions",
    "dataFormats",
    "contexts",
    "custody",
    "retention",
    "inbox",
    "response",
    "shapes",
    "maxSize",
    "allowUnverified",
    "requiredStrength",
];

const TOP_KEYWORDS: [&str; 9] = [
    "@context",
    "type",
    "uri",
    "supersedes",
    "allowCustodyChange",
    "structure",
    "predicates",
    "queries",
    "proof",
];

const QUERY_KEYWORDS: [&str; 5] = ["template", "params", "maxRows", "maxSteps", "maxBindings"];

/// The most named queries a protocol declares.
pub const MAX_QUERIES: usize = 64;

fn budget_at(q: &Map<String, Value>, key: &str, ptr: &str) -> Result<Option<u64>, ProtocolError> {
    match q.get(key) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            invalid(
                child(ptr, key),
                format!("{key} must be a non-negative integer"),
            )
        }),
    }
}

fn parse_queries(v: &Value, ptr: &str) -> Result<Vec<QueryDecl>, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "queries must be an object of named queries"))?;
    if o.len() > MAX_QUERIES {
        return Err(invalid(
            ptr,
            format!("more than {MAX_QUERIES} named queries"),
        ));
    }
    let mut ids: Vec<&String> = o.keys().collect();
    ids.sort();
    let mut out = Vec::new();
    for id in ids {
        let p = child(ptr, id);
        if !is_type_name(id) {
            return Err(invalid(&p, format!("malformed query id {id}")));
        }
        let q = o
            .get(id)
            .and_then(Value::as_object)
            .ok_or_else(|| invalid(&p, format!("query {id} must be an object")))?;
        for k in q.keys() {
            if !QUERY_KEYWORDS.contains(&k.as_str()) {
                return Err(invalid(child(&p, k), format!("unknown keyword {k}")));
            }
        }
        let template = q
            .get("template")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(child(&p, "template"), format!("query {id} has no template")))?
            .to_string();
        let mut params = Vec::new();
        if let Some(a) = q.get("params") {
            let pp = child(&p, "params");
            let a = a
                .as_array()
                .ok_or_else(|| invalid(&pp, "params must be an array of names"))?;
            for (i, x) in a.iter().enumerate() {
                let name = x.as_str().filter(|n| is_type_name(n)).ok_or_else(|| {
                    invalid(child(&pp, &i.to_string()), "malformed parameter name")
                })?;
                params.push(name.to_string());
            }
        }
        out.push(QueryDecl {
            id: id.clone(),
            pointer: p.clone(),
            template,
            params,
            max_rows: budget_at(q, "maxRows", &p)?,
            max_steps: budget_at(q, "maxSteps", &p)?,
            max_bindings: budget_at(q, "maxBindings", &p)?,
        });
    }
    Ok(out)
}

/// Whether `s` may name a type.
pub fn is_type_name(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.len() <= 64
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A `/`-joined type path, each segment a type name.
pub fn parse_path(s: &str) -> Option<Vec<String>> {
    let segs: Vec<String> = s.split('/').map(str::to_string).collect();
    (!s.is_empty() && segs.len() <= MAX_TYPE_DEPTH && segs.iter().all(|x| is_type_name(x)))
        .then_some(segs)
}

fn str_at<'a>(v: &'a Value, ptr: &str, what: &str) -> Result<&'a str, ProtocolError> {
    v.as_str()
        .ok_or_else(|| invalid(ptr, format!("{what} must be a string")))
}

fn path_at(v: &Value, ptr: &str) -> Result<Vec<String>, ProtocolError> {
    parse_path(str_at(v, ptr, "a type path")?).ok_or_else(|| invalid(ptr, "malformed type path"))
}

fn action_at(v: &Value, ptr: &str) -> Result<Action, ProtocolError> {
    let s = str_at(v, ptr, "an action")?;
    serde_json::from_value(Value::String(s.to_string()))
        .map_err(|_| invalid(ptr, format!("unknown action {s}")))
}

fn action_rule(v: &Value, ptr: &str) -> Result<ActionDecl, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "an action rule must be an object"))?;
    let mut rule = ActionDecl {
        pointer: ptr.to_string(),
        who: None,
        of: None,
        role: None,
        can: Vec::new(),
    };
    let mut has_can = false;
    for (k, x) in o {
        let p = child(ptr, k);
        match k.as_str() {
            "who" => {
                rule.who = Some(match str_at(x, &p, "who")? {
                    "anyone" => WhoDecl::Anyone,
                    "author" => WhoDecl::Author,
                    "recipient" => WhoDecl::Recipient,
                    other => return Err(invalid(&p, format!("unknown who {other}"))),
                })
            }
            "of" => rule.of = Some(path_at(x, &p)?),
            "role" => rule.role = Some(path_at(x, &p)?),
            "can" => {
                has_can = true;
                let a = x
                    .as_array()
                    .ok_or_else(|| invalid(&p, "can must be an array"))?;
                for (i, y) in a.iter().enumerate() {
                    let act = action_at(y, &child(&p, &i.to_string()))?;
                    if rule.can.contains(&act) {
                        return Err(invalid(child(&p, &i.to_string()), "duplicate action"));
                    }
                    rule.can.push(act);
                }
            }
            other => return Err(invalid(&p, format!("unknown keyword {other}"))),
        }
    }
    if !has_can || rule.can.is_empty() {
        return Err(invalid(ptr, "an action rule needs a non-empty can"));
    }
    match (&rule.who, &rule.of, &rule.role) {
        (Some(WhoDecl::Anyone), None, None) => {}
        (Some(WhoDecl::Author | WhoDecl::Recipient), Some(_), None) => {}
        (Some(WhoDecl::Author | WhoDecl::Recipient), None, None) => {
            return Err(invalid(ptr, "who author or recipient needs of"));
        }
        (None, None, Some(_)) => {}
        _ => {
            return Err(invalid(
                ptr,
                "an action rule is {who: anyone}, {who: author|recipient, of} or {role}",
            ));
        }
    }
    Ok(rule)
}

fn retention_at(v: &Value, ptr: &str) -> Result<RetentionDecl, ProtocolError> {
    match v {
        Value::String(s) if s == "forever" => Ok(RetentionDecl::Forever),
        Value::String(s) if s == "until-ack" => Ok(RetentionDecl::UntilAck),
        Value::Object(o) if o.len() == 1 => match o.get("ttl") {
            Some(Value::String(t)) => Ok(RetentionDecl::Ttl(t.clone())),
            _ => Err(invalid(ptr, "retention is forever, until-ack or {ttl}")),
        },
        _ => Err(invalid(ptr, "retention is forever, until-ack or {ttl}")),
    }
}

fn response_at(v: &Value, ptr: &str) -> Result<ResponseDecl, ProtocolError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid(ptr, "response must be {path, ttl}"))?;
    if let Some(k) = o.keys().find(|k| !["path", "ttl"].contains(&k.as_str())) {
        return Err(invalid(child(ptr, k), format!("unknown keyword {k}")));
    }
    let path = path_at(o.get("path").unwrap_or(&Value::Null), &child(ptr, "path"))?;
    let ttl = str_at(
        o.get("ttl").unwrap_or(&Value::Null),
        &child(ptr, "ttl"),
        "ttl",
    )?;
    Ok(ResponseDecl {
        path,
        ttl: ttl.to_string(),
    })
}

fn type_decl(
    o: &Map<String, Value>,
    path: Vec<String>,
    ptr: &str,
    out: &mut Vec<TypeDecl>,
) -> Result<(), ProtocolError> {
    if path.len() > MAX_TYPE_DEPTH {
        return Err(invalid(
            ptr,
            format!("type path deeper than {MAX_TYPE_DEPTH} segments"),
        ));
    }
    if out.len() >= MAX_TYPES {
        return Err(invalid(ptr, format!("more than {MAX_TYPES} types")));
    }
    let mut t = TypeDecl {
        path: path.clone(),
        pointer: ptr.to_string(),
        actions: Vec::new(),
        data_formats: None,
        contexts: Vec::new(),
        custody: None,
        retention: None,
        inbox_open: false,
        response: None,
        shapes: None,
        max_size: None,
        allow_unverified: false,
        required_strength: None,
    };
    let mut children: Vec<(&String, &Map<String, Value>)> = Vec::new();
    for (key, v) in o {
        let p = child(ptr, key);
        match key.as_str() {
            "$actions" => {
                let a = v
                    .as_array()
                    .ok_or_else(|| invalid(&p, "$actions must be an array"))?;
                for (i, r) in a.iter().enumerate() {
                    t.actions.push(action_rule(r, &child(&p, &i.to_string()))?);
                }
            }
            "dataFormats" => {
                let a = v
                    .as_array()
                    .ok_or_else(|| invalid(&p, "dataFormats must be an array"))?;
                let mut formats = Vec::new();
                for (i, f) in a.iter().enumerate() {
                    let fp = child(&p, &i.to_string());
                    let f = str_at(f, &fp, "a media type")?;
                    if !f.contains('/') || f.len() > 255 || f.chars().any(|c| c.is_whitespace()) {
                        return Err(invalid(fp, "malformed media type"));
                    }
                    formats.push(f.to_string());
                }
                t.data_formats = Some(formats);
            }
            "contexts" => {
                let m = v
                    .as_object()
                    .ok_or_else(|| invalid(&p, "contexts must map context URLs to hashes"))?;
                for (url, h) in m {
                    let hp = child(&p, url);
                    let h = str_at(h, &hp, "a context hash")?;
                    t.contexts.push((url.clone(), h.to_string()));
                }
            }
            "custody" => {
                t.custody = Some(match str_at(v, &p, "custody")? {
                    "node" => Custody::Node,
                    "owner" => Custody::Owner,
                    other => return Err(invalid(&p, format!("unknown custody {other}"))),
                })
            }
            "retention" => t.retention = Some(retention_at(v, &p)?),
            "inbox" => match v.as_str() {
                Some("open") => t.inbox_open = true,
                _ => return Err(invalid(&p, "inbox must be \"open\"")),
            },
            "response" => t.response = Some(response_at(v, &p)?),
            "shapes" => t.shapes = Some(parse_shapes(v, &p)?),
            "maxSize" => {
                t.max_size = Some(
                    v.as_u64()
                        .ok_or_else(|| invalid(&p, "maxSize must be a non-negative integer"))?,
                )
            }
            "allowUnverified" => {
                t.allow_unverified = v
                    .as_bool()
                    .ok_or_else(|| invalid(&p, "allowUnverified must be a boolean"))?
            }
            "requiredStrength" => {
                t.required_strength = Some(
                    serde_json::from_value(v.clone())
                        .map_err(|_| invalid(&p, "unknown requiredStrength"))?,
                )
            }
            k if k.starts_with('$') || k.starts_with('@') => {
                return Err(invalid(&p, format!("unknown keyword {k}")));
            }
            k if is_type_name(k) => match v.as_object() {
                Some(c) => children.push((key, c)),
                None => return Err(invalid(&p, format!("type {k} must be an object"))),
            },
            k => return Err(invalid(&p, format!("malformed type name {k}"))),
        }
    }
    out.push(t);
    // Key order, whatever order the JSON map keeps.
    children.sort_by(|a, b| a.0.cmp(b.0));
    for (name, c) in children {
        let mut cp = path.clone();
        cp.push(name.clone());
        type_decl(c, cp, &child(ptr, name), out)?;
    }
    Ok(())
}

fn contexts_at(v: &Value, ptr: &str) -> Result<Vec<String>, ProtocolError> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) if !a.is_empty() => a
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let p = child(ptr, &i.to_string());
                x.as_str().map(str::to_string).ok_or_else(|| {
                    invalid(
                        p,
                        "an @context entry must be a URL (inline contexts are not pinned)",
                    )
                })
            })
            .collect(),
        _ => Err(invalid(ptr, "@context must be a URL or an array of URLs")),
    }
}

/// Parses a protocol document value: closed members, typed declarations, the structure tree
/// within the type and depth limits, shapes in the closed subset and predicates without recursion.
///
/// # Errors
///
/// `InvalidProtocol` with the pointer of the first offending member; `UnsupportedShape` naming a
/// SHACL feature outside the subset.
pub fn parse_value(value: Value) -> Result<ProtocolDoc, ProtocolError> {
    let o = value
        .as_object()
        .ok_or_else(|| invalid("", "a protocol document must be an object"))?;
    for k in o.keys() {
        if !TOP_KEYWORDS.contains(&k.as_str()) {
            return Err(invalid(child("", k), format!("unknown keyword {k}")));
        }
    }
    let contexts = contexts_at(o.get("@context").unwrap_or(&Value::Null), "/@context")?;
    match o.get("type").and_then(Value::as_str) {
        Some(PROTOCOL_TYPE) => {}
        _ => return Err(invalid("/type", format!("type must be {PROTOCOL_TYPE}"))),
    }
    let uri = str_at(o.get("uri").unwrap_or(&Value::Null), "/uri", "uri")?.to_string();
    let supersedes = match o.get("supersedes") {
        None => None,
        Some(v) => Some(str_at(v, "/supersedes", "supersedes")?.to_string()),
    };
    let mut allow_custody_change = Vec::new();
    if let Some(v) = o.get("allowCustodyChange") {
        let a = v
            .as_array()
            .ok_or_else(|| invalid("/allowCustodyChange", "allowCustodyChange must be an array"))?;
        for (i, x) in a.iter().enumerate() {
            allow_custody_change.push(path_at(x, &child("/allowCustodyChange", &i.to_string()))?);
        }
    }
    let structure = o
        .get("structure")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("/structure", "structure must be an object of types"))?;
    let mut types = Vec::new();
    let mut names: Vec<(&String, &Value)> = structure.iter().collect();
    names.sort_by(|a, b| a.0.cmp(b.0));
    for (name, v) in names {
        let p = child("/structure", name);
        if name.starts_with('$') || name.starts_with('@') {
            return Err(invalid(&p, format!("unknown keyword {name}")));
        }
        if !is_type_name(name) {
            return Err(invalid(&p, format!("malformed type name {name}")));
        }
        let t = v
            .as_object()
            .ok_or_else(|| invalid(&p, format!("type {name} must be an object")))?;
        type_decl(t, vec![name.clone()], &p, &mut types)?;
    }
    let predicates = match o.get("predicates") {
        Some(v) => parse_predicates(v, "/predicates")?,
        None => Predicates::default(),
    };
    let queries = match o.get("queries") {
        Some(v) => parse_queries(v, "/queries")?,
        None => Vec::new(),
    };
    Ok(ProtocolDoc {
        contexts,
        uri,
        supersedes,
        allow_custody_change,
        types,
        predicates,
        queries,
        value,
    })
}

/// Parses a protocol document from bytes: at most 256 KiB, JSON, then [`parse_value`]. Never
/// panics, whatever the input.
///
/// # Errors
///
/// `InvalidProtocol` (size, JSON, members) or `UnsupportedShape`.
pub fn parse_protocol_doc(bytes: &[u8]) -> Result<ProtocolDoc, ProtocolError> {
    if bytes.len() > MAX_DOC_BYTES {
        return Err(invalid(
            "",
            format!("document is {} bytes, above {MAX_DOC_BYTES}", bytes.len()),
        ));
    }
    let v: Value =
        serde_json::from_slice(bytes).map_err(|e| invalid("", format!("not JSON: {e}")))?;
    parse_value(v)
}

impl<'de> Deserialize<'de> for ProtocolDoc {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        parse_value(v).map_err(serde::de::Error::custom)
    }
}

impl ProtocolDoc {
    /// The type at `path`.
    pub fn type_at(&self, path: &[String]) -> Option<&TypeDecl> {
        self.types.iter().find(|t| t.path == path)
    }

    /// Types by path.
    pub fn by_path(&self) -> BTreeMap<Vec<String>, &TypeDecl> {
        self.types.iter().map(|t| (t.path.clone(), t)).collect()
    }
}
