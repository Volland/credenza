//! did:webvh method parameters (spec "did:webvh DID Method Parameters"): validation of each
//! entry's `parameters` object and the active set it produces.

use crate::multi;
use crate::reason;
use crate::{IdentityError, LogMethod};
use alloc::string::String;
use alloc::vec::Vec;
use serde_json::{Map, Value};

/// The method value of a standard did:webvh 1.0 log.
pub const METHOD_STANDARD: &str = "did:webvh:1.0";
/// The method value of the Credenza composite extension (adr:0023).
pub const METHOD_COMPOSITE: &str = "did:webvh:1.0+credenza-composite-v1";

/// The default `ttl`, in seconds.
pub const DEFAULT_TTL: u32 = 3600;
/// The largest `ttl` the method allows (2^31 seconds).
pub const MAX_TTL: u64 = 1 << 31;

/// A witness configuration that is in use (`threshold` ≥ 1 of distinct `did:key` witnesses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessConfig {
    pub threshold: u32,
    /// The witness DIDs (`did:key:<multikey>`), distinct.
    pub witnesses: Vec<String>,
}

/// The parameters in force after an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameters {
    pub method: LogMethod,
    pub scid: String,
    pub update_keys: Vec<String>,
    pub next_key_hashes: Vec<String>,
    /// `None` when `witness` is `{}` (no witnesses).
    pub witness: Option<WitnessConfig>,
    pub watchers: Vec<String>,
    pub portable: bool,
    pub deactivated: bool,
    pub ttl: u32,
}

impl Parameters {
    /// Whether key pre-rotation is active: a non-empty `nextKeyHashes`.
    pub fn prerotation(&self) -> bool {
        !self.next_key_hashes.is_empty()
    }
}

/// The parameters an entry sets explicitly. `null` reads as the parameter's default (spec: early
/// implementations used `null`; resolvers SHOULD accept it as the default).
#[derive(Debug, Default)]
pub(crate) struct Delta {
    pub method: Option<LogMethod>,
    pub scid: Option<String>,
    pub update_keys: Option<Vec<String>>,
    pub next_key_hashes: Option<Vec<String>>,
    pub witness: Option<Option<WitnessConfig>>,
    pub watchers: Option<Vec<String>>,
    pub portable: Option<bool>,
    pub deactivated: Option<bool>,
    pub ttl: Option<u32>,
}

fn invalid(entry: usize, reason: &'static str) -> IdentityError {
    IdentityError::LogInvalid { entry, reason }
}

fn strings(v: &Value, entry: usize) -> Result<Vec<String>, IdentityError> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => a
            .iter()
            .map(|s| {
                s.as_str()
                    .map(String::from)
                    .ok_or(invalid(entry, reason::PARAMETERS))
            })
            .collect(),
        _ => Err(invalid(entry, reason::PARAMETERS)),
    }
}

/// Read an entry's `parameters`, validating types and values. `method` is the method in force for
/// this entry (the entry's own `method` for the first entry), used to type-check keys.
pub(crate) fn read_delta(
    raw: &Map<String, Value>,
    entry: usize,
    prior: Option<LogMethod>,
) -> Result<Delta, IdentityError> {
    let mut d = Delta::default();
    if let Some(v) = raw.get("method") {
        d.method = Some(match v.as_str() {
            Some(METHOD_STANDARD) => LogMethod::Standard,
            Some(METHOD_COMPOSITE) => LogMethod::Composite,
            _ => return Err(invalid(entry, reason::METHOD)),
        });
    }
    let method = match (d.method, prior) {
        (Some(m), None) => m,
        (None, Some(p)) => p,
        // A method change mid-log: only the two values above exist, neither is a later version
        // of the other, so a change is a downgrade or a key-type switch; both are refused.
        (Some(m), Some(p)) if m == p => m,
        (Some(_), Some(_)) | (None, None) => return Err(invalid(entry, reason::METHOD)),
    };
    for (k, v) in raw {
        match k.as_str() {
            "method" => {}
            "scid" => {
                d.scid = Some(
                    v.as_str()
                        .map(String::from)
                        .ok_or(invalid(entry, reason::PARAMETERS))?,
                );
            }
            "updateKeys" => {
                let keys = strings(v, entry)?;
                if keys.iter().any(|k| !method.accepts_key(k)) {
                    return Err(invalid(entry, reason::PARAMETERS));
                }
                d.update_keys = Some(keys);
            }
            "nextKeyHashes" => d.next_key_hashes = Some(strings(v, entry)?),
            "watchers" => d.watchers = Some(strings(v, entry)?),
            "witness" => d.witness = Some(read_witness(v, entry, method)?),
            "portable" => match v {
                Value::Bool(b) => d.portable = Some(*b),
                _ => return Err(invalid(entry, reason::PARAMETERS)),
            },
            "deactivated" => match v {
                Value::Bool(b) => d.deactivated = Some(*b),
                Value::Null => d.deactivated = Some(false),
                _ => return Err(invalid(entry, reason::PARAMETERS)),
            },
            "ttl" => {
                d.ttl = Some(match v {
                    Value::Null => DEFAULT_TTL,
                    _ => v
                        .as_u64()
                        .filter(|&t| t <= MAX_TTL)
                        .and_then(|t| u32::try_from(t).ok())
                        .ok_or(invalid(entry, reason::PARAMETERS))?,
                });
            }
            _ => return Err(invalid(entry, reason::PARAMETERS)),
        }
    }
    d.method = Some(method);
    Ok(d)
}

fn read_witness(
    v: &Value,
    entry: usize,
    method: LogMethod,
) -> Result<Option<WitnessConfig>, IdentityError> {
    let bad = || invalid(entry, reason::PARAMETERS);
    let obj = match v {
        Value::Null => return Ok(None),
        Value::Object(o) if o.is_empty() => return Ok(None),
        Value::Object(o) => o,
        _ => return Err(bad()),
    };
    if obj.keys().any(|k| k != "threshold" && k != "witnesses") {
        return Err(bad());
    }
    let threshold = obj
        .get("threshold")
        .and_then(Value::as_u64)
        .and_then(|t| u32::try_from(t).ok())
        .ok_or_else(bad)?;
    let list = obj
        .get("witnesses")
        .and_then(Value::as_array)
        .ok_or_else(bad)?;
    let mut witnesses: Vec<String> = Vec::with_capacity(list.len());
    for w in list {
        let w = w.as_object().ok_or_else(bad)?;
        // `weight` was a field of earlier drafts; it is ignored, anything else is refused.
        if w.keys().any(|k| k != "id" && k != "weight") {
            return Err(bad());
        }
        let id = w.get("id").and_then(Value::as_str).ok_or_else(bad)?;
        let key = multi::did_key_id(id).ok_or_else(bad)?;
        if !method.accepts_key(key) || witnesses.iter().any(|x| x == id) {
            return Err(bad());
        }
        witnesses.push(String::from(id));
    }
    let distinct = u32::try_from(witnesses.len()).map_err(|_| bad())?;
    if threshold == 0 || threshold > distinct {
        return Err(bad());
    }
    Ok(Some(WitnessConfig {
        threshold,
        witnesses,
    }))
}

impl Parameters {
    /// The parameters of the first entry, with defaults for what it leaves out.
    pub(crate) fn first(d: Delta, entry: usize) -> Result<Self, IdentityError> {
        let method = d.method.ok_or(invalid(entry, reason::METHOD))?;
        let scid = d.scid.ok_or(invalid(entry, reason::PARAMETERS))?;
        let update_keys = d.update_keys.ok_or(invalid(entry, reason::PARAMETERS))?;
        Ok(Self {
            method,
            scid,
            update_keys,
            next_key_hashes: d.next_key_hashes.unwrap_or_default(),
            witness: d.witness.unwrap_or_default(),
            watchers: d.watchers.unwrap_or_default(),
            portable: d.portable.unwrap_or(false),
            deactivated: d.deactivated.unwrap_or(false),
            ttl: d.ttl.unwrap_or(DEFAULT_TTL),
        })
    }

    /// The parameters after a later entry: what it sets replaces, what it omits is kept.
    pub(crate) fn then(&self, d: Delta, entry: usize) -> Result<Self, IdentityError> {
        if d.scid.is_some() {
            return Err(invalid(entry, reason::PARAMETERS));
        }
        // `portable: true` only in the first entry, whatever the history.
        if d.portable == Some(true) {
            return Err(invalid(entry, reason::PORTABILITY));
        }
        Ok(Self {
            method: d.method.unwrap_or(self.method),
            scid: self.scid.clone(),
            update_keys: d.update_keys.unwrap_or_else(|| self.update_keys.clone()),
            next_key_hashes: d
                .next_key_hashes
                .unwrap_or_else(|| self.next_key_hashes.clone()),
            witness: d.witness.unwrap_or_else(|| self.witness.clone()),
            watchers: d.watchers.unwrap_or_else(|| self.watchers.clone()),
            portable: self.portable && d.portable.unwrap_or(true),
            deactivated: d.deactivated.unwrap_or(self.deactivated),
            ttl: d.ttl.unwrap_or(self.ttl),
        })
    }
}
