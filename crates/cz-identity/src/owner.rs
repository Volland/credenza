//! Owner DIDs (identity-resolution "Owner DIDs use the composite log extension", "Pre-rotation is
//! enforced"): did:webvh logs in the adr:0023 extension whose every entry commits to next keys.

use crate::multi;
use crate::proof::Signer;
use crate::{
    IdentityError, LogMethod, LogWriter, Timestamp, VerifiedLog, VerifyOptions, WebvhDid, WebvhLog,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use cz_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use cz_crypto::seal::SealPublicKey;
use rand_core::CryptoRng;
use serde_json::{Map, Value, json};

/// What an owner DID is made of.
pub struct OwnerLogInput<'a> {
    /// The method-specific identifier after the SCID: `host[%3Aport][:path…]`.
    pub location: &'a str,
    /// The first entry's `versionTime` (node time of creation).
    pub version_time: Timestamp,
    /// The current update key, which signs the first entry.
    pub update_key: &'a CompositeSigningKey,
    /// The key the DID document lists for authentication and assertion (`#key-1`).
    pub assertion_key: &'a CompositePublicKey,
}

/// The pre-rotation keys a log entry committed to. They belong in the owner keystore only: the
/// log holds just their hashes, and `Debug` shows only those.
pub struct NextKeys {
    keys: Vec<CompositeSigningKey>,
}

impl fmt::Debug for NextKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NextKeys")
            .field("hashes", &self.hashes())
            .finish_non_exhaustive()
    }
}

impl NextKeys {
    fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self {
            keys: alloc::vec![CompositeSigningKey::generate(rng)],
        }
    }

    /// The committed keys, for the keystore.
    pub fn keys(&self) -> &[CompositeSigningKey] {
        &self.keys
    }

    /// The `nextKeyHashes` values committing to these keys.
    pub fn hashes(&self) -> Vec<String> {
        self.keys
            .iter()
            .map(|k| multi::key_hash(&multi::composite_multikey(&k.public_key())))
            .collect()
    }
}

/// A Credenza owner DID log, verified after every write.
#[derive(Debug, Clone)]
pub struct OwnerLog {
    writer: LogWriter,
    verified: VerifiedLog,
}

fn failed(reason: &'static str) -> IdentityError {
    IdentityError::CreateFailed { reason }
}

fn parameters(update: &str, next: Vec<String>) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert(String::from("updateKeys"), json!([update]));
    p.insert(String::from("nextKeyHashes"), json!(next));
    p
}

impl OwnerLog {
    /// Create an owner DID: method `did:webvh:1.0+credenza-composite-v1`, the composite update key
    /// in `updateKeys`, a fresh composite pre-rotation key committed in `nextKeyHashes`, and a
    /// `credenza-composite-jcs-v1` proof. Returns the log and the next keys for the keystore.
    // @tg: implements:: [[openspec:identity-resolution#Owner DIDs use the composite log extension]]
    // @tg: implements:: [[openspec:identity-resolution#Pre-rotation is enforced]] {note: "owner DIDs always commit to next keys"}
    pub fn create<R: CryptoRng + ?Sized>(
        input: &OwnerLogInput<'_>,
        rng: &mut R,
    ) -> Result<(Self, NextKeys), IdentityError> {
        Self::create_with(input, None, rng)
    }

    /// [`OwnerLog::create`] with the hybrid document Credenza creates for owners (design D1):
    /// the composite assertion key as `#key-1` under `authentication` and `assertionMethod`, and
    /// `key_agreement`, an X-Wing key, as `#key-2` under `keyAgreement`.
    // @tg: implements:: [[openspec:identity-resolution#Verification methods are hybrid]] {note: "owner documents"}
    pub fn create_hybrid<R: CryptoRng + ?Sized>(
        input: &OwnerLogInput<'_>,
        key_agreement: &SealPublicKey,
        rng: &mut R,
    ) -> Result<(Self, NextKeys), IdentityError> {
        Self::create_with(input, Some(key_agreement), rng)
    }

    fn create_with<R: CryptoRng + ?Sized>(
        input: &OwnerLogInput<'_>,
        key_agreement: Option<&SealPublicKey>,
        rng: &mut R,
    ) -> Result<(Self, NextKeys), IdentityError> {
        let did = alloc::format!("did:webvh:{{SCID}}:{}", input.location);
        // Check the location with a placeholder SCID of the right shape before signing anything.
        let probe = alloc::format!("did:webvh:{}:{}", "Q".repeat(46), input.location);
        WebvhDid::parse(&probe)?;
        let next = NextKeys::generate(rng);
        let update_mk = multi::composite_multikey(&input.update_key.public_key());
        let assertion_mk = multi::composite_multikey(input.assertion_key);
        let mut params = parameters(&update_mk, next.hashes());
        params.insert(String::from("portable"), Value::Bool(false));
        let state = match key_agreement {
            Some(ka) => crate::hybrid::hybrid_document(&did, input.assertion_key, ka),
            None => {
                let key_id = alloc::format!("{did}#key-1");
                json!({
                    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
                    "id": did,
                    "verificationMethod": [{
                        "id": key_id,
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": assertion_mk,
                    }],
                    "authentication": [key_id],
                    "assertionMethod": [key_id],
                })
            }
        };
        let writer = LogWriter::create(
            LogMethod::Composite,
            input.version_time,
            params,
            state,
            &Signer::Composite(input.update_key),
            rng,
            |_| {},
        )?;
        let verified = Self::check(&writer, input.version_time)?;
        Ok((Self { writer, verified }, next))
    }

    /// Rotate to the committed next key: a new entry whose `updateKeys` is the key `current`
    /// committed to, signed by it, committing in turn to fresh next keys (which are returned).
    pub fn rotate<R: CryptoRng + ?Sized>(
        &mut self,
        current: &NextKeys,
        version_time: Timestamp,
        rng: &mut R,
    ) -> Result<NextKeys, IdentityError> {
        self.update(current, version_time, |_| {}, rng)
    }

    /// Publish the owner's TSP route (design D7): a new version, signed by the committed next key
    /// as every update under pre-rotation is, whose document has one `CredenzaTSPRoute` service
    /// with `route` as its intermediaries (the relay's node VID). An earlier route is replaced.
    // @tg: implements:: [[openspec:identity-resolution#Routes are published in the owner document]]
    pub fn publish_route<R: CryptoRng + ?Sized>(
        &mut self,
        current: &NextKeys,
        route: &[&str],
        version_time: Timestamp,
        rng: &mut R,
    ) -> Result<NextKeys, IdentityError> {
        let did = String::from(self.did());
        self.update(
            current,
            version_time,
            |state| crate::route::set_route(state, &did, Some(route)),
            rng,
        )
    }

    /// Onboard the owner to a relay (design D7, notes N8, N9): one new version, signed by the
    /// committed next key, whose document carries the owner's TSP methods (`#key-2` the SDK's
    /// X-Wing sealing key, `#key-3` its ML-DSA-65 envelope key, the `TSPTransport` endpoint) and
    /// a `CredenzaTSPRoute` with `route` as its intermediaries. Earlier TSP methods and an
    /// earlier route are replaced.
    ///
    /// # Errors
    ///
    /// `NoTspMethods` when `envelope_key` is not an ML-DSA-65 key (nothing is written), or a
    /// failure to append the entry.
    // @tg: implements:: [[openspec:identity-resolution#Routes are published in the owner document]] {note: "onboarding with the TSP methods (notes N9)"}
    pub fn onboard<R: CryptoRng + ?Sized>(
        &mut self,
        current: &NextKeys,
        tsp: &crate::TspPublication<'_>,
        route: &[&str],
        version_time: Timestamp,
        rng: &mut R,
    ) -> Result<NextKeys, IdentityError> {
        let did = String::from(self.did());
        // Checked on a copy first, so the entry is only appended with the methods in place.
        let mut probe = self
            .writer
            .last_state()
            .cloned()
            .ok_or(failed("empty log"))?;
        crate::tsp::set_tsp(&mut probe, tsp.seal_key, tsp.envelope_key, tsp.endpoint)?;
        self.update(
            current,
            version_time,
            |state| {
                if crate::tsp::set_tsp(state, tsp.seal_key, tsp.envelope_key, tsp.endpoint).is_ok()
                {
                    crate::route::set_route(state, &did, Some(route));
                }
            },
            rng,
        )
    }

    /// Drop the owner's TSP route (the owner moves away from its relay): a new version without a
    /// `CredenzaTSPRoute` service.
    pub fn drop_route<R: CryptoRng + ?Sized>(
        &mut self,
        current: &NextKeys,
        version_time: Timestamp,
        rng: &mut R,
    ) -> Result<NextKeys, IdentityError> {
        let did = String::from(self.did());
        self.update(
            current,
            version_time,
            |state| crate::route::set_route(state, &did, None),
            rng,
        )
    }

    /// A new version: `edit` applied to the last document, `updateKeys` the key `current`
    /// committed to, signed by it, committing in turn to fresh next keys (which are returned).
    fn update<R: CryptoRng + ?Sized>(
        &mut self,
        current: &NextKeys,
        version_time: Timestamp,
        edit: impl FnOnce(&mut Value),
        rng: &mut R,
    ) -> Result<NextKeys, IdentityError> {
        let key = current.keys.first().ok_or(failed("no committed key"))?;
        let next = NextKeys::generate(rng);
        let mk = multi::composite_multikey(&key.public_key());
        let mut state = self
            .writer
            .last_state()
            .cloned()
            .ok_or(failed("empty log"))?;
        edit(&mut state);
        self.writer.append(
            version_time,
            parameters(&mk, next.hashes()),
            state,
            &Signer::Composite(key),
            rng,
            |_| {},
        )?;
        self.verified = Self::check(&self.writer, version_time)?;
        Ok(next)
    }

    /// Load an owner log that was stored: it must verify, in the composite extension.
    pub fn from_jsonl(log: &[u8], now: Timestamp) -> Result<Self, IdentityError> {
        let verified = WebvhLog::verify(log, &VerifyOptions::at(now))?;
        if verified.method() != LogMethod::Composite {
            return Err(failed("not an owner log"));
        }
        let writer = LogWriter::from_verified(&verified)?;
        Ok(Self { writer, verified })
    }

    fn check(writer: &LogWriter, now: Timestamp) -> Result<VerifiedLog, IdentityError> {
        WebvhLog::verify(&writer.to_jsonl(), &VerifyOptions::at(now))
            .map_err(|_| failed("produced log does not verify"))
    }

    /// The log as `did.jsonl`.
    pub fn to_jsonl(&self) -> Vec<u8> {
        self.writer.to_jsonl()
    }

    pub fn verified(&self) -> &VerifiedLog {
        &self.verified
    }

    pub fn did(&self) -> &str {
        self.verified.did()
    }
}
