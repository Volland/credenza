//! did:webvh log verification (spec "Read (Resolve)"), shared by standard 1.0 logs and the
//! adr:0023 composite extension.

use crate::did::WebvhDid;
use crate::multi;
use crate::params::{self, Parameters, WitnessConfig};
use crate::proof;
use crate::reason;
use crate::{IdentityError, Limits, Timestamp};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::jcs::canonicalize_value;
use serde_json::{Map, Value};

/// Which did:webvh variant a log is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogMethod {
    /// did:webvh 1.0: Ed25519 update keys, `eddsa-jcs-2022` proofs. Its keys are classical.
    Standard,
    /// The Credenza extension (adr:0023): composite update keys, `credenza-composite-jcs-v1`.
    Composite,
}

/// What the verifier needs besides the log bytes.
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions<'a> {
    /// The verifier's clock (node time): no `versionTime` may be later than this plus
    /// [`Limits::FUTURE_TOLERANCE_SECS`].
    pub now: Timestamp,
    /// The `did-witness.json` file, needed when the log requires witnesses.
    pub witness_proofs: Option<&'a [u8]>,
    /// The DID being resolved; some entry's `state.id` must equal it. `None` takes the last
    /// entry's `state.id`, which is what an import of a whole log asserts.
    pub did: Option<&'a str>,
}

impl VerifyOptions<'_> {
    /// Options with only a clock: no witness file, the DID taken from the log.
    pub const fn at(now: Timestamp) -> Self {
        Self {
            now,
            witness_proofs: None,
            did: None,
        }
    }
}

/// One verified version of the DID document.
#[derive(Debug, Clone, PartialEq)]
pub struct Version {
    /// The version number (the log line, from 1).
    pub number: u64,
    pub version_id: String,
    /// Start of the version's valid time.
    pub version_time: Timestamp,
    /// End of the valid time: the next version's `versionTime`, `None` for the last version.
    pub valid_until: Option<Timestamp>,
    /// The DID document (`state`).
    pub document: Value,
    /// The parameters in force after this entry.
    pub parameters: Parameters,
    /// The entry as served (one line of `did.jsonl`, without the newline).
    pub line: Vec<u8>,
    /// The JCS form of the entry, compared by [`check_extends`].
    pub canonical: Vec<u8>,
}

impl Version {
    /// The DID this version's document is about (`state.id`).
    pub fn did(&self) -> &str {
        self.document
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// Whether this version deactivates the DID.
    pub fn deactivated(&self) -> bool {
        self.parameters.deactivated
    }

    /// The document with the implicit services of spec "DID URL Resolution" added unless the
    /// controller defined them: `#files` (`relativeRef`, the DID's base URL with a trailing `/`, as
    /// in the spec's example) and `#whois` (`LinkedVerifiablePresentation`, `<base>/whois.vp`).
    pub fn resolved_document(&self) -> Value {
        let mut doc = self.document.clone();
        let did = String::from(self.did());
        let Ok(parsed) = WebvhDid::parse(&did) else {
            return doc;
        };
        let base = parsed.base_url();
        let Some(obj) = doc.as_object_mut() else {
            return doc;
        };
        let services = obj
            .entry("service")
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(list) = services.as_array_mut() else {
            return doc;
        };
        let has = |list: &[Value], frag: &str| {
            list.iter().any(|s| {
                s.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id == frag || id.strip_prefix(did.as_str()) == Some(frag))
            })
        };
        let s = |v: &str| Value::String(String::from(v));
        if !has(list, "#files") {
            let mut m = Map::new();
            m.insert(
                String::from("id"),
                Value::String(alloc::format!("{did}#files")),
            );
            m.insert(String::from("type"), s("relativeRef"));
            m.insert(
                String::from("serviceEndpoint"),
                Value::String(alloc::format!("{base}/")),
            );
            list.push(Value::Object(m));
        }
        if !has(list, "#whois") {
            let mut m = Map::new();
            m.insert(
                String::from("@context"),
                s("https://identity.foundation/linked-vp/contexts/v1"),
            );
            m.insert(
                String::from("id"),
                Value::String(alloc::format!("{did}#whois")),
            );
            m.insert(String::from("type"), s("LinkedVerifiablePresentation"));
            m.insert(
                String::from("serviceEndpoint"),
                Value::String(alloc::format!("{base}/whois.vp")),
            );
            list.push(Value::Object(m));
        }
        doc
    }
}

/// The DID document metadata of a resolved version (spec "Read (Resolve)").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentMetadata {
    pub version_id: String,
    pub version_time: String,
    pub version_number: u64,
    /// `versionTime` of the first entry.
    pub created: String,
    /// `versionTime` of the last entry.
    pub updated: String,
    pub scid: String,
    pub portable: bool,
    pub deactivated: bool,
    pub ttl: u32,
    pub witness: Option<WitnessConfig>,
    pub watchers: Vec<String>,
}

/// A log that passed [`WebvhLog::verify`] in full.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedLog {
    method: LogMethod,
    scid: String,
    versions: Vec<Version>,
}

impl VerifiedLog {
    pub fn method(&self) -> LogMethod {
        self.method
    }

    pub fn scid(&self) -> &str {
        &self.scid
    }

    /// The DID of the latest version.
    pub fn did(&self) -> &str {
        self.versions.last().map(Version::did).unwrap_or_default()
    }

    /// Every version, oldest first; never empty.
    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    pub fn latest(&self) -> Option<&Version> {
        self.versions.last()
    }

    /// Whether the latest version deactivates the DID.
    pub fn deactivated(&self) -> bool {
        self.versions.last().is_some_and(Version::deactivated)
    }

    /// The metadata of version `index` (0-based); `created`, `updated`, `deactivated`,
    /// `witness`, `watchers`, `portable` and `ttl` come from the whole log.
    pub fn metadata(&self, index: usize) -> Option<DocumentMetadata> {
        let v = self.versions.get(index)?;
        let first = self.versions.first()?;
        let last = self.versions.last()?;
        Some(DocumentMetadata {
            version_id: v.version_id.clone(),
            version_time: v.version_time.to_rfc3339(),
            version_number: v.number,
            created: first.version_time.to_rfc3339(),
            updated: last.version_time.to_rfc3339(),
            scid: self.scid.clone(),
            portable: last.parameters.portable,
            deactivated: last.parameters.deactivated,
            ttl: last.parameters.ttl,
            witness: last.parameters.witness.clone(),
            watchers: last.parameters.watchers.clone(),
        })
    }

    /// The log as served: each entry's line followed by `\n`.
    pub fn to_jsonl(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for v in &self.versions {
            out.extend_from_slice(&v.line);
            out.push(b'\n');
        }
        out
    }
}

/// The did:webvh log verifier.
pub struct WebvhLog;

fn invalid(entry: usize, reason: &'static str) -> IdentityError {
    IdentityError::LogInvalid { entry, reason }
}

/// The parts of one log line.
struct Entry {
    version_id: String,
    version_time: String,
    parameters: Map<String, Value>,
    state: Value,
    proofs: Vec<Value>,
}

fn read_entry(line: &[u8], n: usize) -> Result<Entry, IdentityError> {
    let v: Value = serde_json::from_slice(line).map_err(|_| invalid(n, reason::JSON))?;
    let Value::Object(mut obj) = v else {
        return Err(invalid(n, reason::JSON));
    };
    if obj.len() != 5 {
        return Err(invalid(n, reason::JSON));
    }
    let mut take = |k: &str| obj.remove(k).ok_or(invalid(n, reason::JSON));
    let (Value::String(version_id), Value::String(version_time)) =
        (take("versionId")?, take("versionTime")?)
    else {
        return Err(invalid(n, reason::JSON));
    };
    let Value::Object(parameters) = take("parameters")? else {
        return Err(invalid(n, reason::PARAMETERS));
    };
    let state = take("state")?;
    if !state.is_object() {
        return Err(invalid(n, reason::DID));
    }
    let Value::Array(proofs) = take("proof")? else {
        return Err(invalid(n, reason::PROOF));
    };
    if proofs.is_empty() {
        return Err(invalid(n, reason::PROOF));
    }
    Ok(Entry {
        version_id,
        version_time,
        parameters,
        state,
        proofs,
    })
}

impl Entry {
    /// The entry without its proof, with `versionId` replaced: the hash and signing input.
    fn unsigned(&self, version_id: &str) -> Value {
        let mut m = Map::new();
        m.insert(
            String::from("versionId"),
            Value::String(String::from(version_id)),
        );
        m.insert(
            String::from("versionTime"),
            Value::String(self.version_time.clone()),
        );
        m.insert(
            String::from("parameters"),
            Value::Object(self.parameters.clone()),
        );
        m.insert(String::from("state"), self.state.clone());
        Value::Object(m)
    }

    fn with_proofs(&self) -> Value {
        let mut v = self.unsigned(&self.version_id);
        if let Some(m) = v.as_object_mut() {
            m.insert(String::from("proof"), Value::Array(self.proofs.clone()));
        }
        v
    }
}

/// `versionId = <n>-<entryHash>`: exactly one dash, `n` decimal without leading zeros.
fn split_version_id(vid: &str, n: usize) -> Result<&str, IdentityError> {
    let (num, hash) = vid.split_once('-').ok_or(invalid(n, reason::VERSION_ID))?;
    let well_formed = !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
        && !num.starts_with('0')
        && !hash.contains('-');
    if !well_formed || num.parse::<usize>().ok() != Some(n) {
        return Err(invalid(n, reason::VERSION_ID));
    }
    if !multi::is_sha256_multihash(hash) {
        return Err(invalid(n, reason::HASH_CHAIN));
    }
    Ok(hash)
}

fn entry_hash(unsigned: &Value, n: usize) -> Result<String, IdentityError> {
    let c = canonicalize_value(unsigned).map_err(|_| invalid(n, reason::JSON))?;
    Ok(multi::sha256_multihash(&c))
}

/// Spec "Verify SCID": the first entry without proof, `versionId` set to `{SCID}` and every
/// occurrence of the SCID replaced by `{SCID}`, hashes to the SCID.
fn verify_scid(e: &Entry, scid: &str) -> Result<(), IdentityError> {
    if !multi::is_sha256_multihash(scid) {
        return Err(invalid(1, reason::SCID));
    }
    let c = canonicalize_value(&e.unsigned("{SCID}")).map_err(|_| invalid(1, reason::JSON))?;
    let text = core::str::from_utf8(&c).map_err(|_| invalid(1, reason::JSON))?;
    let replaced = text.replace(scid, "{SCID}");
    let v: Value = serde_json::from_str(&replaced).map_err(|_| invalid(1, reason::SCID))?;
    let c = canonicalize_value(&v).map_err(|_| invalid(1, reason::JSON))?;
    if multi::sha256_multihash(&c) == scid {
        Ok(())
    } else {
        Err(invalid(1, reason::SCID))
    }
}

/// Split `did.jsonl` into lines: one JSON object per line, a final newline optional, no blank
/// lines.
fn lines(log: &[u8]) -> Result<Vec<&[u8]>, IdentityError> {
    if log.len() > Limits::MAX_LOG_BYTES {
        return Err(IdentityError::DocumentTooLarge);
    }
    let body = log.strip_suffix(b"\n").unwrap_or(log);
    if body.is_empty() {
        return Err(invalid(1, reason::EMPTY));
    }
    let out: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
    if out.len() > Limits::MAX_ENTRIES {
        return Err(IdentityError::DocumentTooLarge);
    }
    Ok(out)
}

/// What one entry needs from the witnesses, checked after every entry verified.
struct Witnessing {
    entry: usize,
    config: WitnessConfig,
}

impl WebvhLog {
    /// Verify a whole `did.jsonl` log. Every entry is checked, in order; the first failure refuses
    /// the log with `LogInvalid { entry, reason }`, and a partially verified log is never
    /// returned.
    // @tg: implements:: [[openspec:identity-resolution#did:webvh logs are verified in full]]
    // @tg: implements:: [[openspec:identity-resolution#Pre-rotation is enforced]] {note: "verifier side"}
    // @tg: implements:: [[openspec:identity-resolution#Owner DIDs use the composite log extension]] {note: "one verifier for both methods"}
    pub fn verify(log: &[u8], opts: &VerifyOptions<'_>) -> Result<VerifiedLog, IdentityError> {
        let lines = lines(log)?;
        let horizon = opts.now.saturating_add_secs(Limits::FUTURE_TOLERANCE_SECS);
        let mut versions: Vec<Version> = Vec::with_capacity(lines.len());
        let mut witnessing: Vec<Witnessing> = Vec::new();
        let mut active: Option<Parameters> = None;
        let mut first_scid = String::new();
        let mut prev_vid = String::new();
        let mut prev_time: Option<Timestamp> = None;
        let mut prev_did: Option<String> = None;
        let mut did_matches = 0usize;

        for (i, line) in lines.iter().enumerate() {
            let n = i + 1;
            let e = read_entry(line, n)?;
            let prior = active.as_ref();
            if prior.is_some_and(|p| p.deactivated) {
                return Err(invalid(n, reason::DEACTIVATED));
            }

            // 1. Parameters, the keys authorized for this entry, and its witness rule.
            let delta = params::read_delta(&e.parameters, n, prior.map(|p| p.method))?;
            let explicit_keys = delta.update_keys.is_some();
            let explicit_next = delta.next_key_hashes.is_some();
            let (next, authorized, witness_rule) = match prior {
                None => {
                    let p = Parameters::first(delta, n)?;
                    let keys = p.update_keys.clone();
                    let w = p.witness.clone();
                    (p, keys, w)
                }
                Some(prev) => {
                    let p = prev.then(delta, n)?;
                    let keys = if prev.prerotation() {
                        // Pre-rotation: explicit updateKeys and nextKeyHashes, every key committed
                        // in the previous nextKeyHashes; the entry is signed by its own keys.
                        let committed = explicit_keys
                            && explicit_next
                            && p.update_keys
                                .iter()
                                .all(|k| prev.next_key_hashes.contains(&multi::key_hash(k)));
                        if !committed {
                            return Err(invalid(n, reason::PRE_ROTATION));
                        }
                        p.update_keys.clone()
                    } else {
                        prev.update_keys.clone()
                    };
                    // A new witness list takes effect after its entry, except when witnessing
                    // starts (from `{}`), which applies at once.
                    let w = prev.witness.clone().or_else(|| p.witness.clone());
                    (p, keys, w)
                }
            };
            if n == 1 {
                first_scid.clone_from(&next.scid);
            }

            // 2. The entry hash, chained to the predecessor (the SCID for the first entry).
            let hash = split_version_id(&e.version_id, n)?;
            let predecessor = if n == 1 {
                first_scid.as_str()
            } else {
                prev_vid.as_str()
            };
            if entry_hash(&e.unsigned(predecessor), n)? != hash {
                return Err(invalid(n, reason::HASH_CHAIN));
            }

            // 3. Every proof valid, by an authorized key, under the method's cryptosuite.
            let signed = e.unsigned(&e.version_id);
            for p in &e.proofs {
                let key = proof::verify(next.method, p, &signed).map_err(|r| invalid(n, r))?;
                if !authorized.contains(&key) {
                    return Err(invalid(n, reason::UNAUTHORIZED_KEY));
                }
            }

            // 4. versionTime: UTC, strictly increasing, not in the future.
            let t =
                Timestamp::from_rfc3339(&e.version_time).ok_or(invalid(n, reason::VERSION_TIME))?;
            if prev_time.is_some_and(|p| t <= p) {
                return Err(invalid(n, reason::VERSION_TIME));
            }
            if t > horizon {
                return Err(invalid(n, reason::VERSION_TIME_FUTURE));
            }

            // 5. The SCID of the first entry.
            if n == 1 {
                verify_scid(&e, &first_scid)?;
            }

            // 6. state.id: a bare did:webvh DID with the log's SCID; a move needs portability.
            let id = e
                .state
                .get("id")
                .and_then(Value::as_str)
                .ok_or(invalid(n, reason::DID))?;
            let did = WebvhDid::parse(id).map_err(|_| invalid(n, reason::DID))?;
            if did.scid() != first_scid {
                return Err(invalid(n, reason::SCID));
            }
            if let Some(prev) = prev_did.as_deref().filter(|p| *p != id) {
                let aka = e
                    .state
                    .get("alsoKnownAs")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(prev)));
                if !(next.portable && aka) {
                    return Err(invalid(n, reason::PORTABILITY));
                }
            }
            let target = opts.did.unwrap_or(id);
            if opts.did.is_none() || target == id {
                did_matches += 1;
            }

            if let Some(config) = witness_rule {
                witnessing.push(Witnessing { entry: n, config });
            }
            let canonical =
                canonicalize_value(&e.with_proofs()).map_err(|_| invalid(n, reason::JSON))?;
            if let Some(last) = versions.last_mut() {
                last.valid_until = Some(t);
            }
            versions.push(Version {
                number: u64::try_from(n).unwrap_or(u64::MAX),
                version_id: e.version_id.clone(),
                version_time: t,
                valid_until: None,
                document: e.state.clone(),
                parameters: next.clone(),
                line: line.to_vec(),
                canonical,
            });
            prev_vid = e.version_id;
            prev_time = Some(t);
            prev_did = Some(String::from(id));
            active = Some(next);
        }

        if did_matches == 0 {
            return Err(invalid(lines.len(), reason::DID_MISMATCH));
        }
        if !witnessing.is_empty() {
            verify_witnesses(&versions, &witnessing, opts.witness_proofs)?;
        }
        let method = versions
            .first()
            .map_or(LogMethod::Standard, |v| v.parameters.method);
        Ok(VerifiedLog {
            method,
            scid: first_scid,
            versions,
        })
    }
}

/// Spec "Verifying Witness Proofs During Resolution": each entry that needs witnessing has a
/// threshold of distinct listed witnesses with a valid proof on its `versionId` or a later one.
/// Proofs on unknown `versionId`s, by unlisted keys, or that fail verification count for nothing.
fn verify_witnesses(
    versions: &[Version],
    needs: &[Witnessing],
    file: Option<&[u8]>,
) -> Result<(), IdentityError> {
    let first_need = needs.first().map_or(1, |w| w.entry);
    let file = file.ok_or(invalid(first_need, reason::WITNESS))?;
    if file.len() > Limits::MAX_WITNESS_BYTES {
        return Err(IdentityError::DocumentTooLarge);
    }
    let doc: Value =
        serde_json::from_slice(file).map_err(|_| invalid(first_need, reason::WITNESS))?;
    let items = doc.as_array().ok_or(invalid(first_need, reason::WITNESS))?;
    // (entry index from 1, witness DID) of every verified approval.
    let mut approvals: BTreeSet<(usize, String)> = BTreeSet::new();
    for item in items {
        let Some(vid) = item.get("versionId").and_then(Value::as_str) else {
            continue;
        };
        let Some(pos) = versions.iter().position(|v| v.version_id == vid) else {
            continue;
        };
        let Some(v) = versions.get(pos) else {
            continue;
        };
        let mut doc = Map::new();
        doc.insert(String::from("versionId"), Value::String(String::from(vid)));
        let doc = Value::Object(doc);
        let proofs = item.get("proof").and_then(Value::as_array);
        for p in proofs.into_iter().flatten() {
            if let Ok(key) = proof::verify(v.parameters.method, p, &doc) {
                let mut id = String::from("did:key:");
                id.push_str(&key);
                approvals.insert((pos + 1, id));
            }
        }
    }
    for need in needs {
        let distinct = need
            .config
            .witnesses
            .iter()
            .filter(|w| {
                approvals
                    .range((need.entry, String::new())..)
                    .any(|(_, id)| id == *w)
            })
            .count();
        if u32::try_from(distinct).unwrap_or(u32::MAX) < need.config.threshold {
            return Err(invalid(need.entry, reason::WITNESS));
        }
    }
    Ok(())
}

/// Check that `fresh` extends `stored` (design D15): every stored entry is present and unchanged,
/// and `fresh` is not shorter. Returns the number of new entries. A shorter log fails at the first
/// missing entry, a rewritten one at the first entry that differs.
// @tg: implements:: [[openspec:identity-resolution#Logs never shrink or fork]]
pub fn check_extends(stored: &VerifiedLog, fresh: &VerifiedLog) -> Result<usize, IdentityError> {
    for (i, old) in stored.versions.iter().enumerate() {
        match fresh.versions.get(i) {
            Some(new) if new.canonical == old.canonical => {}
            _ => return Err(IdentityError::LogForked { entry: i + 1 }),
        }
    }
    Ok(fresh.versions.len().saturating_sub(stored.versions.len()))
}
