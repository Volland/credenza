//! Writing did:webvh logs (spec "Create (Register)", "Update (Rotate)"): used by
//! [`crate::OwnerLog`] and by fixtures. The writer signs; it does not judge — callers verify the
//! result with [`crate::WebvhLog::verify`].

use crate::multi;
use crate::params::{METHOD_COMPOSITE, METHOD_STANDARD};
use crate::proof::Signer;
use crate::{IdentityError, LogMethod, Timestamp};
use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::jcs::canonicalize_value;
use rand_core::CryptoRng;
use serde_json::{Map, Value};

fn failed(reason: &'static str) -> IdentityError {
    IdentityError::CreateFailed { reason }
}

/// A did:webvh log under construction: entries as JSON values, in order.
#[derive(Debug, Clone)]
pub struct LogWriter {
    method: LogMethod,
    scid: String,
    entries: Vec<Value>,
}

impl LogWriter {
    /// Create the first entry. `parameters` must not hold `method` or `scid` (the writer adds
    /// them); `state` writes the literal `{SCID}` wherever the SCID goes, as may `parameters`.
    /// `tamper` sees the entry after its `versionId` is set and before it is signed.
    pub fn create<R: CryptoRng + ?Sized>(
        method: LogMethod,
        version_time: Timestamp,
        mut parameters: Map<String, Value>,
        state: Value,
        signer: &Signer<'_>,
        rng: &mut R,
        tamper: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<Self, IdentityError> {
        let m = match method {
            LogMethod::Standard => METHOD_STANDARD,
            LogMethod::Composite => METHOD_COMPOSITE,
        };
        parameters.insert(String::from("method"), Value::String(String::from(m)));
        parameters.insert(String::from("scid"), Value::String(String::from("{SCID}")));
        let time = version_time.to_rfc3339();
        let mut entry = Map::new();
        entry.insert(
            String::from("versionId"),
            Value::String(String::from("{SCID}")),
        );
        entry.insert(String::from("versionTime"), Value::String(time.clone()));
        entry.insert(String::from("parameters"), Value::Object(parameters));
        entry.insert(String::from("state"), state);
        let pre = canonicalize_value(&Value::Object(entry)).map_err(|_| failed("json"))?;
        let scid = multi::sha256_multihash(&pre);
        let text = core::str::from_utf8(&pre).map_err(|_| failed("json"))?;
        let entry: Value =
            serde_json::from_str(&text.replace("{SCID}", &scid)).map_err(|_| failed("json"))?;
        let Value::Object(mut entry) = entry else {
            return Err(failed("json"));
        };
        // The entry hash takes the SCID as its predecessor versionId.
        let hash = multi::sha256_multihash(
            &canonicalize_value(&Value::Object(entry.clone())).map_err(|_| failed("json"))?,
        );
        entry.insert(
            String::from("versionId"),
            Value::String(alloc::format!("1-{hash}")),
        );
        tamper(&mut entry);
        let mut w = Self {
            method,
            scid,
            entries: Vec::new(),
        };
        w.sign_and_push(entry, &time, signer, rng)?;
        Ok(w)
    }

    /// Continue a log that verified: its entries as served, its method and SCID.
    pub fn from_verified(log: &crate::VerifiedLog) -> Result<Self, IdentityError> {
        let entries = log
            .versions()
            .iter()
            .map(|v| serde_json::from_slice(&v.line).map_err(|_| failed("json")))
            .collect::<Result<Vec<Value>, _>>()?;
        Ok(Self {
            method: log.method(),
            scid: String::from(log.scid()),
            entries,
        })
    }

    /// Append an entry with `parameters` (`{}` for none) and the new `state`.
    pub fn append<R: CryptoRng + ?Sized>(
        &mut self,
        version_time: Timestamp,
        parameters: Map<String, Value>,
        state: Value,
        signer: &Signer<'_>,
        rng: &mut R,
        tamper: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<(), IdentityError> {
        let prev = self
            .entries
            .last()
            .and_then(|e| e.get("versionId"))
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or(failed("no first entry"))?;
        let time = version_time.to_rfc3339();
        let mut entry = Map::new();
        entry.insert(String::from("versionId"), Value::String(prev));
        entry.insert(String::from("versionTime"), Value::String(time.clone()));
        entry.insert(String::from("parameters"), Value::Object(parameters));
        entry.insert(String::from("state"), state);
        let hash = multi::sha256_multihash(
            &canonicalize_value(&Value::Object(entry.clone())).map_err(|_| failed("json"))?,
        );
        let n = self.entries.len().saturating_add(1);
        entry.insert(
            String::from("versionId"),
            Value::String(alloc::format!("{n}-{hash}")),
        );
        tamper(&mut entry);
        self.sign_and_push(entry, &time, signer, rng)
    }

    fn sign_and_push<R: CryptoRng + ?Sized>(
        &mut self,
        mut entry: Map<String, Value>,
        created: &str,
        signer: &Signer<'_>,
        rng: &mut R,
    ) -> Result<(), IdentityError> {
        let proof = signer
            .prove(&Value::Object(entry.clone()), created, rng)
            .map_err(failed)?;
        entry.insert(String::from("proof"), Value::Array(alloc::vec![proof]));
        self.entries.push(Value::Object(entry));
        Ok(())
    }

    pub fn method(&self) -> LogMethod {
        self.method
    }

    pub fn scid(&self) -> &str {
        &self.scid
    }

    /// The entries written so far.
    pub fn entries(&self) -> &[Value] {
        &self.entries
    }

    /// The last entry's `versionId`.
    pub fn last_version_id(&self) -> Option<&str> {
        self.entries
            .last()
            .and_then(|e| e.get("versionId"))
            .and_then(Value::as_str)
    }

    /// The last entry's `state`.
    pub fn last_state(&self) -> Option<&Value> {
        self.entries.last().and_then(|e| e.get("state"))
    }

    /// The log as `did.jsonl`: one compact JSON line per entry.
    pub fn to_jsonl(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.entries {
            if let Ok(line) = serde_json::to_vec(e) {
                out.extend_from_slice(&line);
            }
            out.push(b'\n');
        }
        out
    }

    /// A witness proof file entry: `{"versionId": vid, "proof": [<proof by signer>]}`.
    pub fn witness_proof<R: CryptoRng + ?Sized>(
        version_id: &str,
        created: Timestamp,
        signer: &Signer<'_>,
        rng: &mut R,
    ) -> Result<Value, IdentityError> {
        let mut doc = Map::new();
        doc.insert(
            String::from("versionId"),
            Value::String(String::from(version_id)),
        );
        let proof = signer
            .prove(&Value::Object(doc.clone()), &created.to_rfc3339(), rng)
            .map_err(failed)?;
        doc.insert(String::from("proof"), Value::Array(alloc::vec![proof]));
        Ok(Value::Object(doc))
    }
}
