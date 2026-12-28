//! TSP through the facade (m2-tsp-identity task 5.1, notes N9): parties, DID resolution over a
//! host fetch, sealing to an owner along its published route, receiving held owner-custody
//! messages into the owner's store, and onboarding (publishing the owner's TSP methods and
//! `CredenzaTSPRoute` in its did:webvh log).
//!
//! - No sockets: [`seal_to_owner`] returns the envelope bytes and the first hop's VID and endpoint
//!   ([`Sealed`]); the host carries them, and hands received bytes to [`Store::receive`]. The
//!   facade builds `cz-tsp` without its native carriers.
//! - DID resolution goes through the host's [`DidFetch`], lent for one call (bindings call host
//!   objects synchronously and do not keep them), and mapped onto `cz_resolve::Fetch` so the
//!   resolver keeps its semantics: not found, redirects it follows itself (HTTPS only), size and
//!   time bounds. The [`Resolver`] object keeps the node-time cache between calls.
//! - No private key byte crosses: a [`TspParty`]'s envelope keys stay in the SDK's secure area,
//!   and a pairwise party's composite author key is the host's opaque [`CompositeKey`], which
//!   signs messages through [`CompositeKey::sign_message`] as before.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use cz_crypto::composite::CompositePublicKey;
use cz_crypto::seal::SealPublicKey;
use cz_identity::{NextKeys, OwnerLog, OwnerLogInput, TspPublication};
use cz_model::Custody;
use cz_resolve::{Fetch, FetchError, ResolverConfig};
use cz_store::NodeTime;
use cz_tsp::admit::{Admission, Admitted};
use cz_tsp::chunk::{AssemblyWindow, Chunker};
use cz_tsp::receive::NoContext;
use cz_tsp::{DidResolver, Party};
use url::Url;

use crate::store::{IngestResult, Inputs, Store, result_of};
use crate::{CompositeKey, CredenzaError, HostError, XWingKey};

// --- host fetch -------------------------------------------------------------------------------

/// Why a host's GET produced no HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFailure {
    /// The host's own time limit fired.
    Timeout,
    /// TLS handshake or certificate validation failed.
    Tls,
    /// The connection could not be made or broke.
    Transport,
}

/// What a host's GET returned: the HTTP status, the `Location` of a redirect, the body (at most
/// `limit` bytes plus one, so an oversized body is detected), or a failure with no response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
    pub failure: Option<FetchFailure>,
}

/// The host's HTTPS GET for DID resolution, the one network exception besides push
/// (identity-resolution "Resolution is the only HTTPS exchange"): GET `url` with TLS validated,
/// no cookies, credentials or request body, redirects not followed (the resolver follows them),
/// reading at most `limit` bytes and giving up after `timeout_ms`. The facade checks both bounds
/// again on the answer.
pub trait DidFetch {
    fn get(&self, url: &str, limit: u64, timeout_ms: u64) -> Result<FetchResponse, HostError>;
}

/// The `cz_resolve::Fetch` meaning of a host's answer.
fn map_fetch(
    answer: Result<FetchResponse, HostError>,
    limit: usize,
    elapsed: Duration,
    timeout: Duration,
) -> Result<Vec<u8>, FetchError> {
    let r = answer.map_err(|_| FetchError::Transport)?;
    match r.failure {
        Some(FetchFailure::Timeout) => return Err(FetchError::Timeout),
        Some(FetchFailure::Tls) => return Err(FetchError::Tls),
        Some(FetchFailure::Transport) => return Err(FetchError::Transport),
        None => {}
    }
    if elapsed >= timeout {
        return Err(FetchError::Timeout);
    }
    match r.status {
        200..=299 if r.body.len() > limit => Err(FetchError::TooLarge),
        200..=299 => Ok(r.body),
        404 | 410 => Err(FetchError::NotFound),
        300..=399 => match r.location {
            Some(location) => Err(FetchError::Redirect { location }),
            None => Err(FetchError::Status(r.status)),
        },
        s => Err(FetchError::Status(s)),
    }
}

/// A host fetch lent for one call.
struct HostFetch<'a>(&'a dyn DidFetch);

impl Fetch for HostFetch<'_> {
    fn get(
        &self,
        url: &cz_resolve::Url,
        limit: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, FetchError> {
        let started = Instant::now();
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let answer = self.0.get(
            url.as_str(),
            u64::try_from(limit).unwrap_or(u64::MAX),
            ms(timeout),
        );
        map_fetch(answer, limit, started.elapsed(), timeout)
    }
}

/// The fetcher a resolver holds between calls: none.
struct NoFetch;

impl Fetch for NoFetch {
    fn get(&self, _: &cz_resolve::Url, _: usize, _: Duration) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Transport)
    }
}

// --- resolver -------------------------------------------------------------------------------

/// What a VID resolved to at a node time: its TSP endpoint and, for an owner, its
/// `CredenzaTSPRoute` intermediaries in order (the last is the owner's relay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVid {
    pub vid: String,
    pub endpoint: String,
    pub route: Vec<String>,
}

/// DID resolution for TSP (`cz_tsp::DidResolver` over `cz-resolve`): `did:peer:2` from the
/// identifier, `did:web` and `did:webvh` through the host's [`DidFetch`], with the default bounds
/// (1 MiB, 10 s, 3 redirects) and a cache whose TTL (5 min) and stale limit (24 h) run on node
/// time. One resolver serves one host; calls on it are serialized.
// @tg: implements:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange]] {note: "facade resolver over the host fetch (notes N9)"}
pub struct Resolver {
    slot: Mutex<Option<cz_resolve::Resolver<NoFetch>>>,
}

impl core::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

fn fresh() -> cz_resolve::Resolver<NoFetch> {
    cz_resolve::Resolver::new(NoFetch, ResolverConfig::default())
}

impl Resolver {
    pub fn new() -> Self {
        Self {
            slot: Mutex::new(Some(fresh())),
        }
    }

    /// Runs `f` with the TSP resolver seam over `fetch`; the cache is kept for the next call.
    pub(crate) fn with<T>(
        &self,
        fetch: &dyn DidFetch,
        f: impl FnOnce(&dyn cz_tsp::Resolver) -> T,
    ) -> T {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let inner = slot.take().unwrap_or_else(fresh);
        let seam = DidResolver::from_resolver(inner.with_fetch(HostFetch(fetch)));
        let out = f(&seam);
        *slot = Some(seam.into_resolver().with_fetch(NoFetch));
        out
    }

    /// Resolve `vid` at node time `at_ms`: its TSP endpoint and route from the DID document
    /// version in force then. `refresh` fetches again inside the TTL (after a relay answered that
    /// it no longer hosts the owner).
    pub fn resolve(
        &self,
        fetch: &dyn DidFetch,
        vid: &str,
        at_ms: u64,
        refresh: bool,
    ) -> Result<ResolvedVid, CredenzaError> {
        let r = self.with(fetch, |r| r.resolve(vid, at_ms, refresh))?;
        Ok(ResolvedVid {
            vid: r.keys.vid,
            endpoint: r.keys.endpoint.to_string(),
            route: r.route,
        })
    }
}

// --- parties --------------------------------------------------------------------------------

/// A TSP party this host holds: a VID with envelope keys (ML-DSA-65 signature, X-Wing seal) in
/// the SDK's secure area, reached at a TSP endpoint. The private keys never leave the area.
pub struct TspParty {
    party: Party,
}

impl core::fmt::Debug for TspParty {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TspParty")
            .field("vid", &self.party.vid())
            .finish_non_exhaustive()
    }
}

fn endpoint_url(endpoint: &str) -> Result<Url, CredenzaError> {
    Url::parse(endpoint).map_err(|e| CredenzaError::DecodeError(format!("TSP endpoint: {e}")))
}

fn tsp_error(e: cz_tsp::KeyError) -> CredenzaError {
    CredenzaError::InternalError(e.to_string())
}

impl TspParty {
    /// A fresh pairwise (or agent) party for `author_key`: a `did:peer:2` naming the composite
    /// author key as `#key-1`, fresh SDK envelope keys as `#key-2` (X-Wing) and `#key-3`
    /// (ML-DSA-65), and `endpoint` as its `TSPTransport` (identity-resolution "Pairwise
    /// identifiers come from the handshake"). The author key stays the host's opaque handle and
    /// signs this party's messages with `CompositeKey::sign_message`.
    // @tg: implements:: [[openspec:identity-resolution#Pairwise identifiers come from the handshake]] {note: "facade pairwise party (notes N9)"}
    pub fn pairwise(author_key: &CompositeKey, endpoint: &str) -> Result<Self, CredenzaError> {
        let author: CompositePublicKey = author_key.signing_key().public_key();
        let party = Party::generate_peer(&author, endpoint_url(endpoint)?).map_err(tsp_error)?;
        Ok(Self { party })
    }

    /// A fresh party for a named VID: an owner's `did:webvh` (published by
    /// [`OwnerDid::onboard`]) or a node's `did:web` (whose `did.json` is
    /// [`TspParty::document_json`]). A `did:peer:2` comes only from [`TspParty::pairwise`].
    pub fn named(vid: &str, endpoint: &str) -> Result<Self, CredenzaError> {
        use cz_identity::DidMethod;
        match cz_identity::did_method(vid) {
            Ok(Some(DidMethod::Webvh | DidMethod::Web)) => {}
            Ok(_) => {
                return Err(CredenzaError::DidInvalid(format!(
                    "{vid}: a named party is a did:webvh owner or a did:web node"
                )));
            }
            Err(e) => return Err(CredenzaError::DidInvalid(e.to_string())),
        }
        Ok(Self {
            party: Party::generate(vid, endpoint_url(endpoint)?),
        })
    }

    pub fn vid(&self) -> String {
        self.party.vid().to_owned()
    }

    pub(crate) fn party(&self) -> &Party {
        &self.party
    }

    pub fn endpoint(&self) -> String {
        self.party.endpoint().to_string()
    }

    /// The JCS of the DID document this party publishes, with `author_key` as its composite
    /// `#key-1` (notes N8): for a `did:peer:2`, the document the identifier resolves to (its
    /// author key is already in it); for a `did:web` node, its `did.json`.
    pub fn document_json(&self, author_key: &CompositeKey) -> Result<String, CredenzaError> {
        let doc = self
            .party
            .document(&author_key.signing_key().public_key())
            .map_err(tsp_error)?;
        crate::jcs(&doc.to_string())
    }
}

// --- sending --------------------------------------------------------------------------------

/// A sealed envelope and its first hop: the host sends `bytes` to `endpoint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The VID of the first hop (the owner's relay, or the first intermediary of its route).
    pub to: String,
    pub endpoint: String,
    /// The CESR bytes of the TSP message.
    pub bytes: Vec<u8>,
}

impl From<cz_tsp::seal::SealError> for CredenzaError {
    fn from(e: cz_tsp::seal::SealError) -> Self {
        use cz_tsp::seal::SealError as E;
        let detail = e.to_string();
        match e {
            E::Unresolvable(_) => Self::Unresolvable(detail),
            E::NoRoute(_) => Self::NoRoute(detail),
            E::Classical(_) => Self::NotPostQuantum(detail),
            E::Sdk(_) => Self::InternalError(detail),
        }
    }
}

impl From<cz_tsp::keys::ResolveFailure> for CredenzaError {
    fn from(e: cz_tsp::keys::ResolveFailure) -> Self {
        Self::Unresolvable(e.to_string())
    }
}

/// Seal `payload` (a signed message from [`crate::signed_message`], or a chunk from
/// [`chunk_data`]) from `sender` to the owner `owner_vid` by `custody`, along the owner's
/// `CredenzaTSPRoute` as resolved at node time `at_ms` (tsp-messaging "Sealing follows custody",
/// "Routes come from the owner's DID document"): node custody sealed to the owner's relay, owner
/// custody end-to-end to the owner nested inside a message to the relay, routed mode through a
/// longer route. When the first hop answers that it no longer hosts the owner (a stale route),
/// seal again with `refresh` set.
// @tg: implements:: [[openspec:tsp-messaging#Sealing follows custody]] {note: "facade send path (notes N9)"}
// @tg: implements:: [[openspec:tsp-messaging#Routes come from the owner's DID document]] {note: "facade send path, refresh on a stale route"}
#[allow(clippy::too_many_arguments)] // every argument is the host's to give; no record would group them
pub fn seal_to_owner(
    custody: Custody,
    sender: &TspParty,
    owner_vid: &str,
    resolver: &Resolver,
    fetch: &dyn DidFetch,
    at_ms: u64,
    refresh: bool,
    payload: &[u8],
) -> Result<Sealed, CredenzaError> {
    let s = resolver.with(fetch, |r| {
        cz_tsp::seal::seal_to_owner(
            custody,
            &sender.party,
            owner_vid,
            r,
            at_ms,
            refresh,
            payload,
        )
    })?;
    Ok(Sealed {
        to: s.to,
        endpoint: s.endpoint.to_string(),
        bytes: s.bytes,
    })
}

/// The chunk payloads of `data` when it is larger than the inline limit (1 MiB), each to be
/// sealed like a message; empty when `data` travels inline. The message itself then names the
/// data by `dataCid` and carries none (tsp-messaging "Large data travels in CID-addressed
/// chunks").
// @tg: implements:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks]] {note: "facade chunker"}
pub fn chunk_data(data: &[u8]) -> Result<Vec<Vec<u8>>, CredenzaError> {
    let chunker = Chunker::default();
    if !chunker.needs_chunks(data.len()) {
        return Ok(Vec::new());
    }
    chunker
        .split(data)
        .map_err(|e| CredenzaError::InputTooLarge(e.to_string()))
}

// --- receiving ------------------------------------------------------------------------------

/// What became of a received TSP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// The message became a record.
    Admitted,
    /// The record was already admitted (a replay); nothing was written.
    Existing,
    /// The envelope or the message was refused; only a receipt was written.
    Refused,
    /// Kept as a receipt only.
    ReceiptOnly,
    /// A chunk, or a message waiting for its chunks: nothing written yet.
    Pending,
    /// A mailbox operation (`credenza/mailbox/v1`): answered, never stored; `reply` is the TSP
    /// message to send back to the sender.
    Mailbox,
}

/// The result of [`Store::receive`]. Fields that do not apply to the outcome are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveResult {
    pub outcome: ReceiveOutcome,
    /// The envelope's innermost sender VID (when the envelope opened).
    pub sender: Option<String>,
    pub record_cid: Option<String>,
    pub witness_json: Option<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub error: Option<String>,
    /// For a mailbox operation: the reply, sealed to the sender, for the host to send.
    pub reply: Option<Vec<u8>>,
}

impl ReceiveResult {
    fn of(sender: Option<String>, r: IngestResult) -> Self {
        use crate::IngestOutcome as I;
        Self {
            outcome: match r.outcome {
                I::Admitted => ReceiveOutcome::Admitted,
                I::Existing => ReceiveOutcome::Existing,
                I::Refused => ReceiveOutcome::Refused,
                I::ReceiptOnly => ReceiveOutcome::ReceiptOnly,
            },
            sender,
            record_cid: r.record_cid,
            witness_json: r.witness_json,
            stage: r.stage,
            rule: r.rule,
            receipt: r.receipt,
            error: r.error,
            reply: None,
        }
    }

    fn refused(
        sender: Option<String>,
        stage: cz_model::Stage,
        rule: String,
        receipt: String,
    ) -> Self {
        Self {
            outcome: ReceiveOutcome::Refused,
            sender,
            record_cid: None,
            witness_json: None,
            stage: Some(cz_ingest::stage_name(stage).to_owned()),
            rule: Some(rule),
            receipt: Some(receipt),
            error: None,
            reply: None,
        }
    }
}

/// The assembly of chunked uploads a store receives, per (sender, CID), within the default
/// window of 10 minutes of node time.
pub(crate) fn assembler() -> cz_tsp::chunk::Assembler {
    cz_tsp::chunk::Assembler::new(cz_tsp::Limits::default().inline, AssemblyWindow::default())
}

impl Store {
    fn assembly(&self) -> MutexGuard<'_, cz_tsp::chunk::Assembler> {
        self.assembler()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Receive, as the owner's core, a TSP message sealed to the owner (the inner message of a
    /// nested owner-custody envelope, as the relay held it), at node time `now_ms`: bound and
    /// open it with `owner`'s keys (`sealedTo = owner`, from the envelope), resolve its sender
    /// through `resolver` and `fetch`, and admit it under the store's protocols, grants and policy
    /// over `inputs`, as [`Store::ingest`] does. Chunks wait for their message; a replay is
    /// `Existing`. Every refusal writes a receipt and is a result, not an error.
    // @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]] {note: "the owner core opens and admits (facade, notes N9)"}
    // @tg: implements:: [[openspec:tsp-messaging#Replays are idempotent]] {note: "facade receive path"}
    #[allow(clippy::too_many_arguments)] // every argument is the host's to give
    pub fn receive(
        &self,
        owner: &TspParty,
        envelope: &[u8],
        resolver: &Resolver,
        fetch: &dyn DidFetch,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<ReceiveResult, CredenzaError> {
        if owner.party.vid() != self.owner_store().vid() {
            return Err(CredenzaError::DidInvalid(format!(
                "{} is not the owner of this store",
                owner.party.vid()
            )));
        }
        let at = u64::try_from(now_ms)
            .map_err(|_| CredenzaError::DecodeError(format!("{now_ms} is not a node time")))?;
        let now = NodeTime(now_ms);
        let limits = cz_tsp::Limits::default();
        let opened = resolver.with(fetch, |r| {
            cz_tsp::receive::open_held(&owner.party, envelope, r, &NoContext, &limits, at)
        });
        let opened = match opened {
            Ok(o) => o,
            Err(refusal) => {
                let receipt = cz_tsp::admit::record(self.owner_store(), &refusal, envelope, now)?;
                return Ok(ReceiveResult::refused(
                    refusal.receipt.sender.clone(),
                    refusal.stage,
                    refusal.rule,
                    receipt,
                ));
            }
        };
        if cz_mailbox::wire::is_op(&opened.payload) {
            // An operation is answered and never stored (tsp-messaging "Mailbox operations are
            // typed TSP payloads"); the reply is sealed back to the authenticated sender.
            let reply = self.mailbox_reply(&opened.sender, &opened.payload, inputs, now_ms)?;
            let keys = resolver
                .with(fetch, |r| r.resolve(&opened.sender, at, false))?
                .keys;
            let sealed = cz_tsp::seal::seal_raw(&owner.party, &keys, &reply)?;
            return Ok(ReceiveResult {
                outcome: ReceiveOutcome::Mailbox,
                sender: Some(opened.sender.clone()),
                record_cid: None,
                witness_json: None,
                stage: None,
                rule: None,
                receipt: None,
                error: None,
                reply: Some(sealed),
            });
        }
        let empty = cz_core::Base::new();
        let base: &dyn cz_ingest::CompiledInputs = match inputs {
            Some(i) => i.compiled(),
            None => &empty,
        };
        let admission = Admission {
            store: self.owner_store(),
            inputs: cz_tsp::admit::Inputs::Composed { base, node: None },
        };
        let sender = Some(opened.sender.clone());
        let out = admission.admit(&opened, &mut self.assembly(), now)?;
        Ok(match out {
            Admitted::Ingested(o) => ReceiveResult::of(sender, result_of(o)),
            Admitted::Pending => ReceiveResult {
                outcome: ReceiveOutcome::Pending,
                sender,
                record_cid: None,
                witness_json: None,
                stage: None,
                rule: None,
                receipt: None,
                error: None,
                reply: None,
            },
            Admitted::Refused {
                stage,
                rule,
                receipt,
            } => ReceiveResult::refused(sender, stage, rule, receipt),
        })
    }

    /// Expire the chunked uploads whose assembly window ended by node time `now_ms`: one
    /// `(admission, data-incomplete)` receipt each, whose IRIs are returned.
    // @tg: implements:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks]] {note: "facade expiry"}
    pub fn expire_uploads(&self, now_ms: i64) -> Result<Vec<String>, CredenzaError> {
        let empty = cz_core::Base::new();
        let admission = Admission {
            store: self.owner_store(),
            inputs: cz_tsp::admit::Inputs::Composed {
                base: &empty,
                node: None,
            },
        };
        Ok(admission.expire(&mut self.assembly(), NodeTime(now_ms))?)
    }
}

// --- onboarding -----------------------------------------------------------------------------

struct OwnerState {
    log: OwnerLog,
    next: NextKeys,
}

/// An owner's did:webvh DID (the composite log extension, pre-rotation always on), as the owner
/// writes it: its log, and the committed next update key, which stays inside this handle.
pub struct OwnerDid {
    state: Mutex<OwnerState>,
}

impl core::fmt::Debug for OwnerDid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnerDid")
            .field("did", &self.did())
            .finish_non_exhaustive()
    }
}

fn identity(e: cz_identity::IdentityError) -> CredenzaError {
    match e {
        cz_identity::IdentityError::DidInvalid { .. } => CredenzaError::DidInvalid(e.to_string()),
        _ => CredenzaError::DidLogInvalid(e.to_string()),
    }
}

impl OwnerDid {
    /// Create an owner DID at `location` (`host[%3Aport][:path…]`) at node time `now_ms`:
    /// `assertion_key` as `#key-1` (authentication and assertion), `key_agreement` as `#key-2`,
    /// signed by `update_key`, committing to a fresh next key. Import the log into the owner's
    /// store with [`crate::DidSource::webvh`] and publish it at the DID's log URL.
    pub fn create(
        location: &str,
        assertion_key: &CompositeKey,
        update_key: &CompositeKey,
        key_agreement: &XWingKey,
        now_ms: i64,
    ) -> Result<Self, CredenzaError> {
        let assertion = assertion_key.signing_key().public_key();
        let input = OwnerLogInput {
            location,
            version_time: cz_resolve::timestamp(now_ms),
            update_key: update_key.signing_key(),
            assertion_key: &assertion,
        };
        let (log, next) = OwnerLog::create_hybrid(
            &input,
            &key_agreement.seal_public(),
            &mut crate::crypto::rng()?,
        )
        .map_err(identity)?;
        Ok(Self {
            state: Mutex::new(OwnerState { log, next }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, OwnerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn did(&self) -> String {
        self.lock().log.did().to_owned()
    }

    /// The log as `did.jsonl`.
    pub fn log(&self) -> Vec<u8> {
        self.lock().log.to_jsonl()
    }

    /// Onboard to a relay at node time `now_ms` (identity-resolution "Routes are published in the
    /// owner document"): a new log version with `party`'s TSP methods (its X-Wing key as `#key-2`,
    /// its ML-DSA-65 envelope key as `#key-3`, its `TSPTransport` endpoint) and a
    /// `CredenzaTSPRoute` listing `route` (the relay's node VID last). `party` must be named for
    /// this DID. Onboarding again (another relay) replaces both. Returns the new log.
    // @tg: implements:: [[openspec:identity-resolution#Routes are published in the owner document]] {note: "facade onboarding (notes N9)"}
    pub fn onboard(
        &self,
        party: &TspParty,
        route: &[String],
        now_ms: i64,
    ) -> Result<Vec<u8>, CredenzaError> {
        let mut st = self.lock();
        if party.party.vid() != st.log.did() {
            return Err(CredenzaError::DidInvalid(format!(
                "{} is not a party of {}",
                party.party.vid(),
                st.log.did()
            )));
        }
        if route.is_empty() {
            return Err(CredenzaError::DecodeError(
                "a route lists at least the relay's node VID".into(),
            ));
        }
        let keys = party.party.public();
        if !keys.post_quantum() {
            return Err(CredenzaError::NotPostQuantum(party.party.vid().to_owned()));
        }
        let seal = SealPublicKey::from_bytes(&keys.encryption_key)?;
        let endpoint = keys.endpoint.to_string();
        let hops: Vec<&str> = route.iter().map(String::as_str).collect();
        let tsp = TspPublication {
            seal_key: &seal,
            envelope_key: &keys.verifying_key,
            endpoint: &endpoint,
        };
        let OwnerState { log, next } = &mut *st;
        let committed = log
            .onboard(
                next,
                &tsp,
                &hops,
                cz_resolve::timestamp(now_ms),
                &mut crate::crypto::rng()?,
            )
            .map_err(identity)?;
        *next = committed;
        Ok(log.to_jsonl())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ok(status: u16, body: &[u8]) -> Result<FetchResponse, HostError> {
        Ok(FetchResponse {
            status,
            location: None,
            body: body.to_vec(),
            failure: None,
        })
    }

    #[test]
    fn host_answers_keep_the_resolver_semantics() {
        let t = Duration::from_secs(10);
        let fast = Duration::from_millis(1);
        assert_eq!(map_fetch(ok(200, b"{}"), 2, fast, t), Ok(b"{}".to_vec()));
        assert_eq!(
            map_fetch(ok(200, b"{}x"), 2, fast, t),
            Err(FetchError::TooLarge)
        );
        assert_eq!(
            map_fetch(ok(404, b""), 2, fast, t),
            Err(FetchError::NotFound)
        );
        assert_eq!(
            map_fetch(ok(410, b""), 2, fast, t),
            Err(FetchError::NotFound)
        );
        assert_eq!(
            map_fetch(ok(500, b""), 2, fast, t),
            Err(FetchError::Status(500))
        );
        assert_eq!(
            map_fetch(ok(302, b""), 2, fast, t),
            Err(FetchError::Status(302))
        );
        let redirect = Ok(FetchResponse {
            status: 301,
            location: Some("https://b.example/x".into()),
            body: Vec::new(),
            failure: None,
        });
        assert_eq!(
            map_fetch(redirect, 2, fast, t),
            Err(FetchError::Redirect {
                location: "https://b.example/x".into()
            })
        );
        assert_eq!(map_fetch(ok(200, b"{}"), 2, t, t), Err(FetchError::Timeout));
        for (f, e) in [
            (FetchFailure::Timeout, FetchError::Timeout),
            (FetchFailure::Tls, FetchError::Tls),
            (FetchFailure::Transport, FetchError::Transport),
        ] {
            let r = Ok(FetchResponse {
                status: 0,
                location: None,
                body: Vec::new(),
                failure: Some(f),
            });
            assert_eq!(map_fetch(r, 2, fast, t), Err(e));
        }
        assert_eq!(
            map_fetch(Err(HostError("offline".into())), 2, fast, t),
            Err(FetchError::Transport)
        );
    }
}
