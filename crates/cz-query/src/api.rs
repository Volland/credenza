//! The JSON forms of the records API (what the facade and the bindings carry).
//!
//! - **Query request**: `{"filter"?, "asOf"?, "asAt"?, "limit"?, "cursor"?}`, the filter in the
//!   oracle encoding of `QFilter` (`{"t":"pathUnder","p":["album"]}`; `{"t":"any"}` when absent),
//!   `asOf` in valid-time seconds, `asAt` in node time, `limit` 1..1000 ([`DEFAULT_LIMIT`] when
//!   absent), `cursor` a token from a previous page's `next`. Decoding is decided from the request
//!   alone: an unknown field, or a field of the wrong shape, is `InvalidQuery { field }`.
//! - **Cursor** (design D3): unpadded base64url of the JCS form of `{"a": addedAt, "i": id}`, the
//!   order key of the last row returned. Any other token is `InvalidQuery { field: "cursor" }`.
//! - **Response**: `{"rows": [entry…], "total": n, "next": token | null}` for a page,
//!   `{"row": entry}` for a read, `{"error": "NotFound"}` (no other field),
//!   `{"error": "InvalidQuery", "field": f}`, `{"error": "BudgetExceeded", "limit": l}`,
//!   `{"error": "UnknownQuery"}` or `{"error": "NoAuthority"}`. Entries are in the oracle
//!   encoding. Responses are serialized in JCS, so equal responses are equal bytes.

use base64ct::{Base64UrlUnpadded, Encoding};
use cz_model::query::{Err, Key, Limit, Out, QFilter, Request, Response};
use serde_json::{Map, Value, json};

use crate::request::invalid;

/// The `limit` of a request that gives none.
pub const DEFAULT_LIMIT: u64 = 100;

/// The fields a query request may carry.
const FIELDS: [&str; 5] = ["asAt", "asOf", "cursor", "filter", "limit"];

fn jcs(v: &Value) -> String {
    serde_json_canonicalizer::to_string(v).unwrap_or_else(|_| v.to_string())
}

/// The cursor token of an order key.
pub fn cursor_token(k: &Key) -> String {
    Base64UrlUnpadded::encode_string(jcs(&json!({"a": k.added_at, "i": k.id})).as_bytes())
}

/// The order key a cursor token encodes; `None` for any other token (not base64url, not the JCS
/// form of exactly `{"a": n, "i": id}`).
// @tg: implements:: [[openspec:record-queries#Pagination is stable under appends]] {note: "key cursors"}
pub fn parse_cursor(token: &str) -> Option<Key> {
    let bytes = Base64UrlUnpadded::decode_vec(token).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let o = v.as_object()?;
    if o.len() != 2 {
        return None;
    }
    let k = Key {
        added_at: o.get("a")?.as_u64()?,
        id: o.get("i")?.as_str()?.to_string(),
    };
    (cursor_token(&k) == token).then_some(k)
}

fn opt_u64(v: Option<&Value>, field: &str) -> Result<Option<u64>, Err> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(x) => x.as_u64().map(Some).ok_or_else(|| invalid(field)),
    }
}

/// A query request from its JSON form.
///
/// # Errors
///
/// `InvalidQuery { field }`: `request` when it is not a JSON object, else the first unknown
/// field (in code-point order), else the first field of the wrong shape in the order `filter`,
/// `asOf`, `asAt`, `limit`, `cursor`.
pub fn decode_query(json: &str) -> Result<Request, Err> {
    let v: Value = serde_json::from_str(json).map_err(|_| invalid("request"))?;
    decode_query_value(&v)
}

/// [`decode_query`] over a parsed value.
///
/// # Errors
///
/// As [`decode_query`].
pub fn decode_query_value(v: &Value) -> Result<Request, Err> {
    let o: &Map<String, Value> = v.as_object().ok_or_else(|| invalid("request"))?;
    let mut keys: Vec<&String> = o.keys().collect();
    keys.sort();
    if let Some(k) = keys.into_iter().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(invalid(k));
    }
    let filter = match o.get("filter") {
        None | Some(Value::Null) => QFilter::Any,
        Some(f) => serde_json::from_value(f.clone()).map_err(|_| invalid("filter"))?,
    };
    let as_of = opt_u64(o.get("asOf"), "asOf")?;
    let as_at = opt_u64(o.get("asAt"), "asAt")?;
    let limit = opt_u64(o.get("limit"), "limit")?.unwrap_or(DEFAULT_LIMIT);
    let cursor = match o.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(parse_cursor(t).ok_or_else(|| invalid("cursor"))?),
        Some(_) => return Err(invalid("cursor")),
    };
    Ok(Request {
        filter,
        as_of,
        as_at,
        limit,
        cursor,
    })
}

fn limit_name(l: Limit) -> &'static str {
    match l {
        Limit::Rows => "rows",
        Limit::Steps => "steps",
        Limit::Bindings => "bindings",
    }
}

/// The JSON form of an error.
pub fn error_json(e: &Err) -> Value {
    match e {
        Err::NotFound => json!({"error": "NotFound"}),
        Err::InvalidQuery { field } => json!({"error": "InvalidQuery", "field": field}),
        Err::BudgetExceeded { l } => json!({"error": "BudgetExceeded", "limit": limit_name(*l)}),
        Err::UnknownQuery => json!({"error": "UnknownQuery"}),
        Err::NoAuthority => json!({"error": "NoAuthority"}),
    }
}

fn to<T: serde::Serialize>(x: &T) -> Value {
    serde_json::to_value(x).unwrap_or(Value::Null)
}

/// The JSON form of a response.
pub fn response_json(r: &Response) -> Value {
    match r {
        Response::Page { p } => json!({
            "rows": p.rows.iter().map(to).collect::<Vec<_>>(),
            "total": p.total,
            "next": p.next.as_ref().map(cursor_token),
        }),
        Response::Row { e } => json!({"row": to(e)}),
        Response::Bindings { bs } => json!({"bindings": to(bs)}),
        Response::Error { e } => error_json(e),
    }
}

/// The JCS form of a response: equal responses are equal bytes.
pub fn response_string(r: &Response) -> String {
    jcs(&response_json(r))
}

/// The JCS form of a subscription event: `{"t":"deliver","id":…}` or
/// `{"t":"ended","reason":"grant-revoked"}`.
pub fn event_string(o: &Out) -> String {
    jcs(&to(o))
}
