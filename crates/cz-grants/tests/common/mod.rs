//! Shared fixtures of the grant suite: a temporary owner store with its owner imported,
//! deterministic composite parties (`did:peer:2`), signed grant credentials, presentations and the
//! messages that carry them, and a base protocol `P1` whose type `notes` only grants authorize.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use chacha20::ChaCha20Rng;
use cz_crypto::composite::{CTX, CompositeSigningKey};
use cz_grants::credential::{CredentialSubject, GRANT_TYPES, GrantCredential, GrantScope};
use cz_grants::proof::ASSERTION;
use cz_grants::{
    CREDENTIALS_V2, GRANTS_CONTEXT, GrantInputs, RevocationDoc, record_message, sign_document,
};
use cz_identity::PublicKey;
use cz_ingest::{
    CompiledInputs, DidSource, ImportOutcome, IngestOutcome, OwnerSignature, ProtocolRef,
    SignedMessage, StaticInputs, TypeRules, import_did, import_request, ingest, peer_did,
    signed_form, signing_input,
};
use cz_model::{Action, ActionRule, Cond, Filter, GrantKind, Who};
use cz_store::{Cid, NodeTime, OpenMode, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use rand_core::SeedableRng;
use serde_json::{Value, json};

/// 2027-01-15T08:00:00Z.
pub const T0: NodeTime = NodeTime(1_800_000_000_000);
pub const P1: &str = "P1";
pub const P1_URI: &str = "https://example.com/protocols/p1";
pub const JAN: &str = "2027-01-01T00:00:00Z";
pub const CREATED: &str = "2027-01-10T00:00:00Z";

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn later(t: NodeTime, ms: i64) -> NodeTime {
    NodeTime(t.0 + ms)
}

pub fn ms(t: NodeTime) -> u64 {
    u64::try_from(t.0).unwrap()
}

pub struct Party {
    pub seed: u8,
    pub key: CompositeSigningKey,
    pub did: String,
}

impl Party {
    /// The party's first verification method.
    pub fn vm(&self) -> String {
        format!("{}#key-1", self.did)
    }
}

pub fn composite(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
}

pub fn peer_of(seed: u8) -> String {
    static DIDS: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<u8, String>>> =
        std::sync::OnceLock::new();
    let map = DIDS.get_or_init(Default::default);
    if let Some(d) = map.lock().unwrap().get(&seed) {
        return d.clone();
    }
    let did = peer_did(&[PublicKey::Composite(composite(seed).public_key())]);
    map.lock().unwrap().insert(seed, did.clone());
    did
}

pub fn party(seed: u8) -> Party {
    Party {
        seed,
        key: composite(seed),
        did: peer_of(seed),
    }
}

pub fn owner() -> Party {
    party(1)
}
pub fn agent_a() -> Party {
    party(2)
}
pub fn agent_b() -> Party {
    party(3)
}
pub fn agent_c() -> Party {
    party(4)
}
pub fn gateway() -> Party {
    party(5)
}
pub fn node() -> Party {
    party(6)
}
pub fn stranger() -> Party {
    party(9)
}

/// The signed form of `m` by `p`.
pub fn signed(p: &Party, m: &Value, data: Option<&[u8]>) -> SignedMessage {
    let input = signing_input(&serde_json::to_vec(m).unwrap()).unwrap();
    let sig = p
        .key
        .sign_rfc10073(&input, CTX, &mut rng(p.seed))
        .unwrap()
        .encode();
    SignedMessage::local(signed_form(m, &sig, data))
}

pub fn record_cid(s: &SignedMessage) -> Cid {
    cz_ingest::decode_message(&s.payload).unwrap().signed_cid
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub native: Arc<NativeHost>,
    pub owner: Party,
    pub store: OwnerStore,
}

impl Env {
    /// An owner store with the owner and every fixture party (`did:peer:2`) imported.
    pub fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let native = Arc::new(NativeHost::new(dir.path().join("stores")));
        let owner = owner();
        let host: Arc<dyn StoreHost> = native.clone();
        let store = OwnerStore::open(host, &owner.did, OpenMode::Create).unwrap();
        let env = Env {
            dir,
            native,
            owner,
            store,
        };
        env.import_peer(&env.owner.did.clone());
        for p in [
            agent_a(),
            agent_b(),
            agent_c(),
            gateway(),
            node(),
            stranger(),
        ] {
            env.import_peer(&p.did);
        }
        env
    }

    pub fn import(&self, source: &DidSource<'_>, now: NodeTime) -> ImportOutcome {
        let sig = self
            .owner
            .key
            .sign(&import_request(source), &mut rng(77))
            .unwrap();
        import_did(
            &self.store,
            &OwnerSignature {
                signer: &self.owner.did,
                signature: &sig,
            },
            source,
            now,
        )
        .unwrap()
    }

    pub fn import_peer(&self, did: &str) {
        match self.import(&DidSource::Peer(did), T0) {
            ImportOutcome::Imported { .. } => {}
            other => panic!("import of {did} refused: {other:?}"),
        }
    }

    pub fn inputs<'a>(&self, base: &'a StaticInputs) -> GrantInputs<'a> {
        GrantInputs::load(&self.store, base).unwrap()
    }

    pub fn ingest_at(
        &self,
        s: SignedMessage,
        inputs: &dyn CompiledInputs,
        at: NodeTime,
    ) -> IngestOutcome {
        ingest(&self.store, s, inputs, at).unwrap()
    }

    /// Ingests at `at` with inputs freshly loaded over `base`.
    pub fn send(&self, s: SignedMessage, base: &StaticInputs, at: NodeTime) -> IngestOutcome {
        let inputs = self.inputs(base);
        self.ingest_at(s, &inputs, at)
    }
}

/// P1 with type `notes` (and `notes/comment`) that no rule opens: only the owner and grants
/// authorize; everyone in the fixtures is related.
pub fn base() -> StaticInputs {
    let rules = TypeRules::default().formats(&["application/json"]);
    StaticInputs::builder()
        .type_(P1, &["notes"], Vec::new(), rules.clone())
        .type_(P1, &["notes", "comment"], Vec::new(), rules.clone())
        .type_(
            P1,
            &["open"],
            vec![ActionRule {
                who: Who::Anyone,
                can: vec![Action::Create],
            }],
            rules,
        )
        .relationship(&agent_a().did)
        .relationship(&agent_b().did)
        .relationship(&agent_c().did)
        .relationship(&gateway().did)
        .relationship(&stranger().did)
        .build()
        .unwrap()
}

pub fn grants_protocol() -> ProtocolRef {
    cz_grants::protocol::default_protocol()
}

/// A scope on P1 `path` with `actions`, valid from January 2027, delegating `may_delegate` more.
pub fn scope(path: &[&str], actions: &[Action], may_delegate: u64) -> GrantScope {
    GrantScope {
        protocol: P1.into(),
        protocol_path: path.iter().map(|s| (*s).to_string()).collect(),
        actions: actions.to_vec(),
        filter: None,
        valid_from: JAN.into(),
        valid_until: None,
        conditions: None,
        may_delegate: (may_delegate > 0).then_some(may_delegate),
        history: None,
    }
}

/// An unsigned delegation credential.
pub fn credential(
    issuer: &str,
    grantee: &str,
    scope: GrantScope,
    parent: Option<&str>,
) -> GrantCredential {
    GrantCredential {
        context: vec![CREDENTIALS_V2.into(), GRANTS_CONTEXT.into()],
        types: GRANT_TYPES.iter().map(|s| (*s).to_string()).collect(),
        issuer: issuer.into(),
        subject: CredentialSubject { id: grantee.into() },
        kind: GrantKind::Delegation,
        parent: parent.map(str::to_string),
        scope,
        proof: None,
    }
}

/// `c` signed by `issuer` (created [`CREATED`]).
pub fn sign(c: &GrantCredential, issuer: &Party) -> Value {
    sign_at(c, issuer, CREATED)
}

pub fn sign_at(c: &GrantCredential, issuer: &Party, created: &str) -> Value {
    sign_document(
        &c.to_value(),
        &issuer.key,
        &issuer.vm(),
        created,
        ASSERTION,
        &mut rng(issuer.seed.wrapping_add(50)),
    )
    .unwrap()
}

/// The id of a signed credential.
pub fn id_of(v: &Value) -> String {
    cz_grants::GrantCredential::from_value(v.clone())
        .unwrap()
        .id
}

/// A grant from `issuer` to `grantee`, signed.
pub fn grant(issuer: &Party, grantee: &str, scope: GrantScope, parent: Option<&str>) -> Value {
    sign(&credential(&issuer.did, grantee, scope, parent), issuer)
}

/// A relay grant from `author` to `relay` on P1 (actions `["process"]`).
pub fn relay_grant(author: &Party, relay: &str, actions: &[Action]) -> Value {
    let mut c = credential(&author.did, relay, scope(&[], actions, 0), None);
    c.kind = GrantKind::Relay;
    sign(&c, author)
}

/// The message by `author` writing credential `cred` under `credenza:grants` path `grant`.
pub fn grant_msg(author: &Party, cred: &Value, parent: Option<&str>) -> SignedMessage {
    let data = serde_json::to_vec(cred).unwrap();
    let m = record_message(
        &author.did,
        &grants_protocol(),
        &["grant"],
        Some(&data),
        parent,
        "2027-01-15T08:00:00Z",
    );
    signed(author, &m, Some(&data))
}

/// The message by `author` revoking grant `id`.
pub fn revoke_msg(author: &Party, id: &str) -> SignedMessage {
    let data = RevocationDoc::of(id).to_bytes();
    let m = record_message(
        &author.did,
        &grants_protocol(),
        &["revocation"],
        Some(&data),
        None,
        "2027-01-15T08:00:00Z",
    );
    signed(author, &m, Some(&data))
}

/// A P1 `create` by `author` at `path`, acting under `grant`, carrying `{"n": n}`.
pub fn p1_write(author: &Party, path: &[&str], grant: Option<&str>, n: u32) -> SignedMessage {
    p1_op(author, "create", path, grant, n)
}

pub fn p1_op(
    author: &Party,
    op: &str,
    path: &[&str],
    grant: Option<&str>,
    n: u32,
) -> SignedMessage {
    let data = format!("{{\"n\":{n}}}");
    let mut m = json!({
        "op": op,
        "author": author.did,
        "protocol": {"uri": P1_URI, "hash": P1},
        "path": path,
        "dateCreated": "2027-01-15T08:00:00Z",
        "dataCid": Cid::of(data.as_bytes()).to_string(),
        "dataFormat": "application/json",
    });
    if let Some(g) = grant {
        m["grant"] = json!(g);
    }
    signed(author, &m, Some(data.as_bytes()))
}

/// A presentation by `holder` of `creds`, signed by `signer` (normally the holder).
pub fn vp(holder: &str, signer: &Party, creds: &[Value]) -> Vec<u8> {
    let v = cz_grants::present(
        holder,
        creds,
        &signer.key,
        &format!("{holder}#key-1"),
        CREATED,
        &mut rng(signer.seed.wrapping_add(60)),
    )
    .unwrap();
    serde_json::to_vec(&v).unwrap()
}

pub fn admitted(o: &IngestOutcome) -> Cid {
    match o {
        IngestOutcome::Admitted { record, .. } => *record,
        other => panic!("expected an admission, got {other:?}"),
    }
}

pub fn refused(o: &IngestOutcome) -> (String, Option<String>) {
    match o {
        IngestOutcome::Refused { rule, error, .. } => (rule.clone(), error.clone()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

pub fn refused_rule(o: &IngestOutcome) -> String {
    refused(o).0
}

/// A condition `and(senderIn [a], fact "kyc" sender)`.
pub fn sender_in_and_kyc(a: &str) -> Cond {
    Cond::And {
        a: Box::new(Cond::SenderIn { vs: vec![a.into()] }),
        b: Box::new(Cond::Fact {
            pred: "kyc".into(),
            who: cz_model::Subject::Sender,
        }),
    }
}

pub fn any_filter() -> Filter {
    Filter::Any
}

/// The grant ids of `State.grants` of freshly loaded inputs.
pub fn state_grant_ids(env: &Env, base: &StaticInputs) -> Vec<String> {
    let i = env.inputs(base);
    i.grants().iter().map(|g| g.id.clone()).collect()
}

/// Runs `bodies` through the Lean oracle and asserts each result equals the Rust one; returns
/// the Rust results.
pub fn oracle_agrees(bodies: &[cz_model::CaseBody]) -> Vec<cz_model::CaseResult> {
    let lean =
        cz_oracle::lean::LeanRunner::locate().expect("set CZ_ORACLE_LEAN to the built Lean oracle");
    let lines: Vec<String> = bodies
        .iter()
        .enumerate()
        .map(|(i, b)| cz_oracle::runner::case_line(&format!("cz-grants/{i}"), b).unwrap())
        .collect();
    let out = lean.run(&lines).unwrap();
    assert_eq!(out.len(), bodies.len());
    bodies
        .iter()
        .zip(out)
        .enumerate()
        .map(|(i, (b, l))| {
            let rust = cz_oracle::runner::rust_result(&cz_model::Case {
                id: format!("cz-grants/{i}"),
                expect: None,
                body: b.clone(),
            });
            assert_eq!(
                serde_json::to_value(&rust).unwrap(),
                l["result"],
                "case {i}: Rust and Lean disagree: {}",
                lines[i]
            );
            rust
        })
        .collect()
}

/// The model message of a P1 write by `author` at `path` under `grant` at node time `at`.
pub fn model_message(
    author: &str,
    action: Action,
    path: &[&str],
    grant: Option<&str>,
    at: u64,
) -> cz_model::Message {
    cz_model::Message {
        author: author.into(),
        sender: author.into(),
        sealed_to: cz_model::Custody::Node,
        protocol: P1.into(),
        path: path.iter().map(|s| (*s).to_string()).collect(),
        action,
        recipient: None,
        parent: None,
        grant: grant.map(str::to_string),
        at,
        author_sig_ok: true,
    }
}

/// The witness of an admission.
pub fn witness(o: &IngestOutcome) -> cz_model::Witness {
    match o {
        IngestOutcome::Admitted { witness, .. } => witness.clone(),
        other => panic!("expected an admission, got {other:?}"),
    }
}

/// `grantChain` ids of a witness.
pub fn chain_ids(o: &IngestOutcome) -> Vec<String> {
    match witness(o) {
        cz_model::Witness::GrantChain { ids } => ids,
        other => panic!("expected grantChain, got {other:?}"),
    }
}

/// `s` as received over TSP from `sender`.
pub fn via(mut s: SignedMessage, sender: &Party) -> SignedMessage {
    s.sender = Some(sender.did.clone());
    s
}

/// A request by `author` for `scope`, timing out after `ttl_secs`.
pub fn request_msg(author: &Party, scope: GrantScope, ttl_secs: u64) -> SignedMessage {
    let data = cz_grants::GrantRequestDoc::new(scope, ttl_secs).to_bytes();
    let m = record_message(
        &author.did,
        &grants_protocol(),
        &["request"],
        Some(&data),
        None,
        "2027-01-15T08:00:00Z",
    );
    signed(author, &m, Some(&data))
}
