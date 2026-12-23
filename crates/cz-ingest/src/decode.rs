//! Strict decoding of the signed form (design D19, record-ingest "Messages are strict and
//! bounded"): `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}` where `M` has
//! exactly the fields `op`, `author`, `recipient`, `protocol` (`uri`, `hash`), `path`, `parent`,
//! `grant`, `dataCid`, `dataFormat` and `dateCreated`, optional ones omitted rather than null.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use cz_model::Action;
use cz_store::Cid;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use serde_json::value::RawValue;

/// The `type` of the signed form.
pub const SIGNED_TYPE: &str = "credenza/message/v1";
/// The domain-separation prefix of the author signature: it signs `PREFIX ‖ JCS(message)`.
pub const SIGNING_PREFIX: &[u8] = b"credenza/message/v1\0";
/// The largest inner message, in bytes as it appears in the payload (design D11).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// The most path segments a message may have.
pub const MAX_PATH_SEGMENTS: usize = 8;
/// The longest VID accepted in `author` or `recipient` (a `did:peer:2` with a composite key is
/// about 2.7 KB).
pub const MAX_VID_BYTES: usize = 8 * 1024;
/// The largest payload read at all: the message, a signature and base64url data at the ceiling.
/// A larger payload is refused with `data-too-large` without being parsed.
pub const MAX_PAYLOAD_BYTES: usize = 90 << 20;

/// Why a payload did not decode (all refused with `malformed-message`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed message: {0}")]
pub struct DecodeError(pub String);

fn bad(reason: impl Into<String>) -> DecodeError {
    DecodeError(reason.into())
}

/// A message's protocol reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolRef {
    pub uri: String,
    pub hash: String,
}

/// The inner message, decoded and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub op: Action,
    pub author: String,
    pub recipient: Option<String>,
    pub protocol: ProtocolRef,
    pub path: Vec<String>,
    pub parent: Option<String>,
    pub grant: Option<String>,
    pub data_cid: Option<Cid>,
    pub data_format: Option<String>,
    pub date_created: String,
}

/// A decoded signed form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub message: Message,
    /// `JCS(message)`: the bytes the author signed after [`SIGNING_PREFIX`], kept with the record.
    pub message_jcs: Vec<u8>,
    /// The detached composite signature (multibase `u`), not yet verified.
    pub author_sig: String,
    /// The attached data, decoded from base64url.
    pub data: Option<Vec<u8>>,
    /// The record id: the CID of `JCS({"type", "message", "authorSig"})` (design D8).
    pub signed_cid: Cid,
}

/// A present field: `null` is refused (optional fields are omitted, never null).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireForm<'a> {
    #[serde(rename = "type")]
    ty: String,
    #[serde(borrow)]
    message: &'a RawValue,
    #[serde(rename = "authorSig")]
    author_sig: String,
    #[serde(default, deserialize_with = "present")]
    data: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProtocol {
    uri: String,
    hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireMessage {
    op: String,
    author: String,
    #[serde(default, deserialize_with = "present")]
    recipient: Option<String>,
    protocol: WireProtocol,
    path: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    parent: Option<String>,
    #[serde(default, deserialize_with = "present")]
    grant: Option<String>,
    #[serde(default, deserialize_with = "present")]
    data_cid: Option<String>,
    #[serde(default, deserialize_with = "present")]
    data_format: Option<String>,
    date_created: String,
}

fn vid(s: &str, field: &str) -> Result<(), DecodeError> {
    let ok = s.starts_with("did:")
        && s.len() <= MAX_VID_BYTES
        && !s.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(bad(format!("{field} is not a DID")))
    }
}

fn token(s: &str, field: &str) -> Result<(), DecodeError> {
    if s.is_empty() || s.chars().any(char::is_control) {
        Err(bad(format!("{field} is empty or has control characters")))
    } else {
        Ok(())
    }
}

/// Multibase `u` (base64url, no padding), canonical only.
pub fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    let body = s.strip_prefix('u')?;
    let raw = Base64UrlUnpadded::decode_vec(body).ok()?;
    (Base64UrlUnpadded::encode_string(&raw) == body).then_some(raw)
}

/// Multibase `u` encoding of data, as the signed form carries it.
pub fn encode_base64url(data: &[u8]) -> String {
    let mut s = String::from("u");
    s.push_str(&Base64UrlUnpadded::encode_string(data));
    s
}

/// Decode a signed form strictly: exact field sets at both levels, no duplicate keys (whichever
/// value a lenient parser would keep), no null fields, the inner message at most 16 KiB and its
/// path at most 8 segments. Never panics, whatever the input.
///
/// # Errors
///
/// [`DecodeError`] for anything that is not a well-formed signed form.
// @tg: implements:: [[openspec:record-ingest#Messages are strict and bounded]]
pub fn decode_message(payload: &[u8]) -> Result<Decoded, DecodeError> {
    let form: WireForm<'_> = serde_json::from_slice(payload).map_err(|e| bad(e.to_string()))?;
    if form.ty != SIGNED_TYPE {
        return Err(bad("type is not credenza/message/v1"));
    }
    let raw = form.message.get();
    if raw.len() > MAX_MESSAGE_BYTES {
        return Err(bad(format!(
            "message is {} bytes, above {MAX_MESSAGE_BYTES}",
            raw.len()
        )));
    }
    let w: WireMessage = serde_json::from_str(raw).map_err(|e| bad(e.to_string()))?;
    let op: Action =
        serde_json::from_value(Value::String(w.op)).map_err(|_| bad("op is not an action"))?;
    vid(&w.author, "author")?;
    if let Some(r) = &w.recipient {
        vid(r, "recipient")?;
    }
    token(&w.protocol.uri, "protocol.uri")?;
    token(&w.protocol.hash, "protocol.hash")?;
    if w.path.is_empty() || w.path.len() > MAX_PATH_SEGMENTS {
        return Err(bad(format!(
            "path has {} segments (1 to {MAX_PATH_SEGMENTS})",
            w.path.len()
        )));
    }
    for seg in &w.path {
        if seg.is_empty() || seg.contains('/') || seg.chars().any(char::is_control) {
            return Err(bad(
                "path segment is empty or has '/' or control characters",
            ));
        }
    }
    if let Some(p) = &w.parent {
        token(p, "parent")?;
    }
    if let Some(g) = &w.grant {
        token(g, "grant")?;
    }
    let data_cid = match &w.data_cid {
        Some(c) => Some(Cid::parse(c).map_err(|_| bad("dataCid is not a CIDv1"))?),
        None => None,
    };
    if let Some(f) = &w.data_format {
        token(f, "dataFormat")?;
    }
    if data_cid.is_some() != w.data_format.is_some() {
        return Err(bad("dataCid and dataFormat go together"));
    }
    if cz_identity::Timestamp::from_rfc3339(&w.date_created).is_none() {
        return Err(bad("dateCreated is not an RFC 3339 UTC instant"));
    }
    let data = match &form.data {
        Some(d) => Some(decode_base64url(d).ok_or_else(|| bad("data is not multibase base64url"))?),
        None => None,
    };
    if data.is_some() && data_cid.is_none() {
        return Err(bad("data without dataCid"));
    }
    let message_jcs = cz_crypto::jcs::canonicalize(raw.as_bytes())
        .map_err(|_| bad("message has no canonical form"))?;
    let message_value: Value = serde_json::from_str(raw).map_err(|e| bad(e.to_string()))?;
    let signed = serde_json::json!({
        "type": SIGNED_TYPE,
        "message": message_value,
        "authorSig": form.author_sig.clone(),
    });
    let signed_jcs = cz_crypto::jcs::canonicalize_value(&signed)
        .map_err(|_| bad("signed form has no canonical form"))?;
    Ok(Decoded {
        message: Message {
            op,
            author: w.author,
            recipient: w.recipient,
            protocol: ProtocolRef {
                uri: w.protocol.uri,
                hash: w.protocol.hash,
            },
            path: w.path,
            parent: w.parent,
            grant: w.grant,
            data_cid,
            data_format: w.data_format,
            date_created: w.date_created,
        },
        message_jcs,
        author_sig: form.author_sig,
        data,
        signed_cid: Cid::of(&signed_jcs),
    })
}

/// The bytes an author signs for `message` (JSON): `"credenza/message/v1\0" ‖ JCS(message)`.
///
/// # Errors
///
/// [`DecodeError`] when the message has no JCS form.
pub fn signing_input(message_json: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let jcs = cz_crypto::jcs::canonicalize(message_json)
        .map_err(|_| bad("message has no canonical form"))?;
    let mut m = Vec::with_capacity(SIGNING_PREFIX.len() + jcs.len());
    m.extend_from_slice(SIGNING_PREFIX);
    m.extend_from_slice(&jcs);
    Ok(m)
}

/// The signed form of a message, its signature and optional data, as `ingest` takes it.
pub fn signed_form(message: &Value, author_sig: &str, data: Option<&[u8]>) -> Vec<u8> {
    let mut form = serde_json::Map::new();
    form.insert("type".into(), Value::String(SIGNED_TYPE.into()));
    form.insert("message".into(), message.clone());
    form.insert("authorSig".into(), Value::String(author_sig.into()));
    if let Some(d) = data {
        form.insert("data".into(), Value::String(encode_base64url(d)));
    }
    serde_json::to_vec(&Value::Object(form)).unwrap_or_default()
}
