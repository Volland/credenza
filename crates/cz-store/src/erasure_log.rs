//! The erasure log (design D5): one entry per admitted erasure request, kept beside the store and
//! outside every backup.
//!
//! An entry is `"CZE1" ‖ len (u32 BE) ‖ body ‖ chain (32)`, where
//! `body = erasedAt (i64 BE) ‖ record CID (36, binary) ‖ signed request bytes` and
//! `chain = SHA-256(previous chain ‖ body)`, the first entry chaining from
//! `SHA-256("credenza/erasure-log/v1")`. The signature inside the request authenticates what is
//! erased and by whom; the chain makes any modified, dropped or reordered byte detectable,
//! including in the unsigned `erasedAt`.

use sha2::{Digest as _, Sha256};

use crate::cid::Cid;
use crate::error::StoreError;
use crate::types::NodeTime;

const MAGIC: &[u8; 4] = b"CZE1";
const SEED: &[u8] = b"credenza/erasure-log/v1";

/// A verified erasure request: who signed it and which record it erases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedErasure {
    /// The VID whose signature verified.
    pub author: String,
    /// The record the request erases.
    pub record: Cid,
}

/// Checks the author signature of a signed erasure request (ingest plugs in composite-signature
/// verification against the author key valid at node time).
pub trait ErasureVerifier {
    /// Verifies `signed` and returns what it erases.
    ///
    /// # Errors
    ///
    /// A description of why the request does not verify.
    fn verify(&self, signed: &[u8]) -> Result<VerifiedErasure, String>;
}

impl<F> ErasureVerifier for F
where
    F: Fn(&[u8]) -> Result<VerifiedErasure, String>,
{
    fn verify(&self, signed: &[u8]) -> Result<VerifiedErasure, String> {
        self(signed)
    }
}

/// One parsed erasure-log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// The original erasure's node time.
    pub erased_at: NodeTime,
    /// The erased record.
    pub record: Cid,
    /// The signed request bytes.
    pub signed: Vec<u8>,
}

fn seed() -> [u8; 32] {
    Sha256::digest(SEED).into()
}

fn chain(prev: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(body);
    h.finalize().into()
}

/// Parses a whole log, checking every entry's framing and chain.
///
/// # Errors
///
/// `ErasureLogInvalid` naming the first entry that does not parse or chain.
pub fn parse(log: &[u8]) -> Result<Vec<LogEntry>, StoreError> {
    let mut out = Vec::new();
    let mut prev = seed();
    let mut rest = log;
    while !rest.is_empty() {
        let entry = out.len();
        let bad = || StoreError::ErasureLogInvalid { entry };
        let (magic, r) = rest.split_at_checked(4).ok_or_else(bad)?;
        if magic != MAGIC {
            return Err(bad());
        }
        let (len, r) = r.split_at_checked(4).ok_or_else(bad)?;
        let len = u32::from_be_bytes(len.try_into().map_err(|_| bad())?);
        let (body, r) = r
            .split_at_checked(usize::try_from(len).map_err(|_| bad())?)
            .ok_or_else(bad)?;
        let (hash, r) = r.split_at_checked(32).ok_or_else(bad)?;
        let expect = chain(&prev, body);
        if hash != expect {
            return Err(bad());
        }
        let (at, b) = body.split_at_checked(8).ok_or_else(bad)?;
        let (cid, signed) = b.split_at_checked(36).ok_or_else(bad)?;
        out.push(LogEntry {
            erased_at: NodeTime(i64::from_be_bytes(at.try_into().map_err(|_| bad())?)),
            record: Cid::from_binary(cid).map_err(|_| bad())?,
            signed: signed.to_vec(),
        });
        prev = expect;
        rest = r;
    }
    Ok(out)
}

/// The chain value after the last entry of `log` (the seed for an empty log).
///
/// # Errors
///
/// `ErasureLogInvalid` when the log does not parse.
pub(crate) fn last_chain(log: &[u8]) -> Result<[u8; 32], StoreError> {
    let mut prev = seed();
    for e in parse(log)? {
        prev = chain(&prev, &body(&e));
    }
    Ok(prev)
}

fn body(e: &LogEntry) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + 36 + e.signed.len());
    b.extend_from_slice(&e.erased_at.0.to_be_bytes());
    b.extend_from_slice(&e.record.to_bytes());
    b.extend_from_slice(&e.signed);
    b
}

/// Encodes `entry` to follow a log whose last chain value is `prev`.
///
/// # Errors
///
/// `Inconsistent` when the request is larger than 4 GiB.
pub(crate) fn encode(prev: &[u8; 32], entry: &LogEntry) -> Result<Vec<u8>, StoreError> {
    let body = body(entry);
    let len = u32::try_from(body.len())
        .map_err(|_| StoreError::Inconsistent("erasure request too large".into()))?;
    let mut out = Vec::with_capacity(4 + 4 + body.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&chain(prev, &body));
    Ok(out)
}
