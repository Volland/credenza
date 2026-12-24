//! The TSP payload of a Credenza message (tsp-messaging "Payload is a canonical Credenza
//! message", m2-tsp-identity design D8): the UTF-8 JCS form of
//! `{"type":"credenza/message/v1","message":M,"authorSig":S}` with optional `"data"`, and the
//! `credenza/chunk/v1` payload that carries data above the inline limit (design D10).
//!
//! Decoding is strict at both levels. The wrapper must be exactly JCS (one byte form per payload,
//! so `messageHash` is stable) with exactly its four keys: anything else is `payload-malformed`.
//! The fields of `M` are then judged by record-ingest's rule `malformed-message`: unknown, missing
//! or null fields. Versioning goes through `type`, never through ignored fields.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// The `type` of a message payload.
pub const MESSAGE_TYPE: &str = "credenza/message/v1";
/// The `type` of a chunk payload.
pub const CHUNK_TYPE: &str = "credenza/chunk/v1";
/// The domain-separation prefix of the author signature: `PREFIX ‖ JCS(message)`.
pub const SIGNING_PREFIX: &[u8] = b"credenza/message/v1\0";
/// The largest `message` object after decryption (tsp-messaging "Envelopes are bounded").
pub const MAX_MESSAGE_OBJECT: usize = 64 * 1024;
/// The sha2-256 multihash prefix: code `0x12`, length 32.
pub const SHA2_256_MULTIHASH: [u8; 2] = [0x12, 0x20];

/// Why a payload was refused. The rule id is what the refusal receipt records.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Not JCS, not a JSON object, a wrapper key unknown or missing, a wrong `type`, or `data`
    /// without a `dataCid` (rule `payload-malformed`).
    #[error("payload-malformed: {0}")]
    PayloadMalformed(String),
    /// A field of `M` unknown, missing, null or of the wrong type (rule `malformed-message`).
    #[error("malformed-message: {0}")]
    MalformedMessage(String),
    /// `M` is larger than [`MAX_MESSAGE_OBJECT`] (rule `payload-too-large`).
    #[error("payload-too-large: message is {0} bytes")]
    PayloadTooLarge(usize),
}

impl WireError {
    /// The refusal rule id.
    pub const fn rule(&self) -> &'static str {
        match self {
            WireError::PayloadMalformed(_) => "payload-malformed",
            WireError::MalformedMessage(_) => "malformed-message",
            WireError::PayloadTooLarge(_) => "payload-too-large",
        }
    }
}

/// A present field: `null` is refused (optional fields are omitted, never null).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// A message's protocol reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolRef {
    pub uri: String,
    pub hash: String,
}

/// The inner message `M` (record-ingest "Messages are strict and bounded"): exactly these fields,
/// optional ones omitted rather than null. `dateCreated` is informational; every check uses node
/// time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MessageBody {
    pub op: String,
    pub author: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient: Option<String>,
    pub protocol: ProtocolRef,
    pub path: Vec<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grant: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub data_cid: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub data_format: Option<String>,
    pub date_created: String,
}

/// A decoded message payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    pub message: MessageBody,
    /// `JCS(M)`, the bytes after [`SIGNING_PREFIX`] that the author signed.
    pub message_jcs: Vec<u8>,
    /// The detached composite author signature (multibase `u`), not verified here.
    pub author_sig: String,
    /// The inline data as carried (multibase `u` base64url), not decoded here.
    pub data: Option<String>,
}

/// `messageHash = sha2-256(JCS(M))` (tsp-messaging "Replays are idempotent"): the signature is
/// excluded because ML-DSA signing is randomized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageHash(pub [u8; 32]);

impl MessageHash {
    /// The hash of `JCS(M)` bytes.
    pub fn of_jcs(message_jcs: &[u8]) -> MessageHash {
        MessageHash(Sha256::digest(message_jcs).into())
    }

    /// The multihash form: `0x12 0x20 ‖ digest`.
    pub fn multihash(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        out.extend_from_slice(&SHA2_256_MULTIHASH);
        out.extend_from_slice(&self.0);
        out
    }
}

impl core::fmt::Display for MessageHash {
    /// Lowercase hex of the multihash.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.multihash() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

fn malformed(reason: impl Into<String>) -> WireError {
    WireError::PayloadMalformed(reason.into())
}

/// The JCS bytes of a JSON value.
fn jcs(v: &Value) -> Result<Vec<u8>, WireError> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| malformed(e.to_string()))
}

/// Parses `bytes` as one JSON object whose JCS form is exactly `bytes`.
fn canonical_object(bytes: &[u8]) -> Result<Map<String, Value>, WireError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| malformed(e.to_string()))?;
    // A duplicate key, a key out of order, whitespace or a non-canonical number or string escape
    // all re-encode to other bytes.
    if jcs(&v)? != bytes {
        return Err(malformed("not the JCS form"));
    }
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(malformed("not a JSON object")),
    }
}

/// The exact key set of a wrapper: `required` all present, nothing beyond `required ∪ optional`.
fn exact_keys(
    m: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), WireError> {
    for k in required {
        if !m.contains_key(*k) {
            return Err(malformed(alloc::format!("missing key {k}")));
        }
    }
    for k in m.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(malformed(alloc::format!("unknown key {k}")));
        }
    }
    Ok(())
}

fn string_field(m: &Map<String, Value>, k: &str) -> Result<String, WireError> {
    match m.get(k) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(malformed(alloc::format!("{k} is not a string"))),
    }
}

/// Decodes a message payload strictly (design D8).
///
/// # Errors
///
/// [`WireError::PayloadMalformed`] for the wrapper, [`WireError::PayloadTooLarge`] for a `message`
/// over 64 KiB, [`WireError::MalformedMessage`] for the fields of `M`.
// @tg: implements:: [[openspec:tsp-messaging#Payload is a canonical Credenza message]]
// @tg: implements:: [[openspec:tsp-messaging#Payload data is referenced by CID]] {note: "data only beside dataCid"}
pub fn decode_payload(bytes: &[u8]) -> Result<Payload, WireError> {
    let m = canonical_object(bytes)?;
    exact_keys(&m, &["type", "message", "authorSig"], &["data"])?;
    if string_field(&m, "type")? != MESSAGE_TYPE {
        return Err(malformed("type is not credenza/message/v1"));
    }
    let author_sig = string_field(&m, "authorSig")?;
    let data = match m.get("data") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(malformed("data is not a string")),
    };
    let message = m.get("message").cloned().unwrap_or(Value::Null);
    let Value::Object(fields) = &message else {
        return Err(malformed("message is not an object"));
    };
    // Data belongs to a message only through `dataCid` (tsp-messaging "Payload data is referenced
    // by CID"): data beside an absent or null `dataCid` is a wrapper error.
    if data.is_some() && !matches!(fields.get("dataCid"), Some(Value::String(_))) {
        return Err(malformed("data without dataCid"));
    }
    let message_jcs = jcs(&message)?;
    if message_jcs.len() > MAX_MESSAGE_OBJECT {
        return Err(WireError::PayloadTooLarge(message_jcs.len()));
    }
    let body: MessageBody =
        serde_json::from_value(message).map_err(|e| WireError::MalformedMessage(e.to_string()))?;
    Ok(Payload {
        message: body,
        message_jcs,
        author_sig,
        data,
    })
}

impl Payload {
    /// `messageHash` of `M`.
    pub fn message_hash(&self) -> MessageHash {
        MessageHash::of_jcs(&self.message_jcs)
    }

    /// The bytes the author signs: [`SIGNING_PREFIX`] ‖ `JCS(M)`.
    pub fn signing_input(&self) -> Vec<u8> {
        signing_input(&self.message_jcs)
    }
}

/// [`SIGNING_PREFIX`] ‖ `message_jcs`.
pub fn signing_input(message_jcs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_PREFIX.len().saturating_add(message_jcs.len()));
    out.extend_from_slice(SIGNING_PREFIX);
    out.extend_from_slice(message_jcs);
    out
}

/// The JCS payload of `message` with its signature and optional inline data (multibase `u`).
///
/// # Errors
///
/// [`WireError::PayloadMalformed`] when the parts have no JCS form.
pub fn encode_payload(
    message: &MessageBody,
    author_sig: &str,
    data: Option<&str>,
) -> Result<Vec<u8>, WireError> {
    let mut form = Map::new();
    form.insert("type".into(), Value::String(MESSAGE_TYPE.into()));
    form.insert(
        "message".into(),
        serde_json::to_value(message).map_err(|e| malformed(e.to_string()))?,
    );
    form.insert("authorSig".into(), Value::String(author_sig.into()));
    if let Some(d) = data {
        form.insert("data".into(), Value::String(d.into()));
    }
    jcs(&Value::Object(form))
}

/// One `credenza/chunk/v1` payload: part `index` of `count` of the data named by `dataCid`.
///
/// On the wire a chunk is its JCS header `{"count","dataCid","index","type"}`, one `\n`, and the
/// raw bytes: binary, so a chunk of the inline limit stays within the envelope bound (the inline
/// limit plus 64 KiB of framing), which base64url could not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub data_cid: String,
    pub index: u32,
    pub count: u32,
    pub bytes: Vec<u8>,
}

/// The largest chunk header read (a CID and two integers fit well within it).
pub const MAX_CHUNK_HEADER: usize = 512;

/// Decodes a chunk payload strictly: a JCS header with exactly its four keys, `index < count`, a
/// newline, then at least one byte.
///
/// # Errors
///
/// [`WireError::PayloadMalformed`] for anything else.
pub fn decode_chunk(bytes: &[u8]) -> Result<Chunk, WireError> {
    let head_len = bytes
        .iter()
        .take(MAX_CHUNK_HEADER)
        .position(|b| *b == b'\n')
        .ok_or_else(|| malformed("no chunk header"))?;
    let (head, rest) = bytes.split_at(head_len);
    let body = rest.get(1..).unwrap_or_default();
    let m = canonical_object(head)?;
    exact_keys(&m, &["type", "dataCid", "index", "count"], &[])?;
    if string_field(&m, "type")? != CHUNK_TYPE {
        return Err(malformed("type is not credenza/chunk/v1"));
    }
    let int = |k: &str| -> Result<u32, WireError> {
        m.get(k)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| malformed(alloc::format!("{k} is not a small integer")))
    };
    let (index, count) = (int("index")?, int("count")?);
    if count == 0 || index >= count {
        return Err(malformed("index is not below count"));
    }
    if body.is_empty() {
        return Err(malformed("empty chunk"));
    }
    Ok(Chunk {
        data_cid: string_field(&m, "dataCid")?,
        index,
        count,
        bytes: body.to_vec(),
    })
}

/// The wire form of a chunk.
///
/// # Errors
///
/// [`WireError::PayloadMalformed`] when its header has no JCS form.
pub fn encode_chunk(c: &Chunk) -> Result<Vec<u8>, WireError> {
    let mut form = Map::new();
    form.insert("type".into(), Value::String(CHUNK_TYPE.into()));
    form.insert("dataCid".into(), Value::String(c.data_cid.clone()));
    form.insert("index".into(), Value::from(c.index));
    form.insert("count".into(), Value::from(c.count));
    let mut out = jcs(&Value::Object(form))?;
    out.push(b'\n');
    out.extend_from_slice(&c.bytes);
    Ok(out)
}

/// Whether a payload is a chunk, read from its header's `type` without decoding the rest:
/// `"type"` is the header's last key, so the header ends with it.
pub fn is_chunk(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .take(MAX_CHUNK_HEADER)
        .position(|b| *b == b'\n')
        .and_then(|n| bytes.get(..n))
        .is_some_and(|head| head.ends_with(CHUNK_MARKER.as_bytes()))
}

const CHUNK_MARKER: &str = "\"type\":\"credenza/chunk/v1\"}";
