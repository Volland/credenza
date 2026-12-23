//! The query suite (m1-records-api tasks 5.x, 6.2): one fixed story ingested into an owner store
//! through `cz-ingest` and `cz-grants`, then a fixed list of records-API requests and subscription
//! polls, each answer one line `label<TAB>JCS` (long answers as their CID, [`digest`]). It runs natively (`tests/store.rs`, against
//! `cz-store-native`) and on wasm32 against an OPFS-backed store in headless Chromium
//! (`tests/browser.rs`); both compare their lines with `tests/suite/expected.txt`, so the two
//! targets answer byte-identical responses.
//!
//! Everything is deterministic: composite keys from fixed seeds, signatures and grant proofs from
//! seeded ChaCha20, node times given to ingest.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_types
)]

use chacha20::ChaCha20Rng;
use cz_crypto::composite::{CTX, CompositeSigningKey};
use cz_grants::credential::{CredentialSubject, GRANT_TYPES, GrantCredential, GrantScope};
use cz_grants::proof::ASSERTION;
use cz_grants::{
    CREDENTIALS_V2, GRANTS_CONTEXT, GrantInputs, RevocationDoc, record_message, sign_document,
};
use cz_identity::PublicKey;
use cz_ingest::{
    DidSource, ImportOutcome, IngestOutcome, OwnerSignature, SignedMessage, StaticInputs,
    TypeRules, import_did, import_request, ingest, peer_did, signed_form, signing_input,
};
use cz_model::query::QFilter;
use cz_model::{Action, ActionRule, GrantKind, State};
use cz_query::store::{StoreSubscription, authz_state, principal_of, query_json, read_json};
use cz_store::{Cid, NodeTime, OwnerStore};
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

pub fn at(ms: i64) -> NodeTime {
    NodeTime(T0.0 + ms)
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
    pub fn vm(&self) -> String {
        format!("{}#key-1", self.did)
    }
}

pub fn party(seed: u8) -> Party {
    let key = CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32]);
    let did = peer_did(&[PublicKey::Composite(key.public_key())]);
    Party { seed, key, did }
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

pub fn signed(p: &Party, m: &Value, data: Option<&[u8]>) -> SignedMessage {
    let input = signing_input(&serde_json::to_vec(m).unwrap()).unwrap();
    let sig = p
        .key
        .sign_rfc10073(&input, CTX, &mut rng(p.seed))
        .unwrap()
        .encode();
    SignedMessage::local(signed_form(m, &sig, data))
}

/// P1 with `notes` (and below it `notes/a`) and `secret`, JSON and JSON-LD content, only the owner
/// and grants authorize; agents A and B are related.
pub fn base() -> StaticInputs {
    let rules = TypeRules::default().formats(&["application/json", "application/ld+json"]);
    let owner_only: Vec<ActionRule> = Vec::new();
    StaticInputs::builder()
        .type_(P1, &["notes"], owner_only.clone(), rules.clone())
        .type_(P1, &["notes", "a"], owner_only.clone(), rules.clone())
        .type_(P1, &["secret"], owner_only, rules)
        .relationship(&agent_a().did)
        .relationship(&agent_b().did)
        .build()
        .unwrap()
}

/// A read scope on P1 `path`, valid from January 2027.
pub fn read_scope(path: &[&str], history: bool) -> GrantScope {
    GrantScope {
        protocol: P1.into(),
        protocol_path: path.iter().map(|s| (*s).to_string()).collect(),
        actions: vec![Action::Read],
        filter: None,
        valid_from: JAN.into(),
        valid_until: None,
        conditions: None,
        may_delegate: None,
        history: history.then_some(true),
    }
}

/// A signed delegation from `issuer` to `grantee`.
pub fn grant(issuer: &Party, grantee: &str, scope: GrantScope) -> Value {
    delegation(issuer, grantee, scope, None)
}

/// A signed delegation from `issuer` to `grantee`, under the grant `parent` when given.
pub fn delegation(issuer: &Party, grantee: &str, scope: GrantScope, parent: Option<&str>) -> Value {
    let c = GrantCredential {
        context: vec![CREDENTIALS_V2.into(), GRANTS_CONTEXT.into()],
        types: GRANT_TYPES.iter().map(|s| (*s).to_string()).collect(),
        issuer: issuer.did.clone(),
        subject: CredentialSubject { id: grantee.into() },
        kind: GrantKind::Delegation,
        parent: parent.map(str::to_string),
        scope,
        proof: None,
    };
    sign_document(
        &c.to_value(),
        &issuer.key,
        &issuer.vm(),
        CREATED,
        ASSERTION,
        &mut rng(issuer.seed.wrapping_add(50)),
    )
    .unwrap()
}

pub fn id_of(v: &Value) -> String {
    GrantCredential::from_value(v.clone()).unwrap().id
}

pub fn grant_msg(author: &Party, cred: &Value) -> SignedMessage {
    let data = serde_json::to_vec(cred).unwrap();
    let m = record_message(
        &author.did,
        &cz_grants::protocol::default_protocol(),
        &["grant"],
        Some(&data),
        None,
        "2027-01-15T08:00:00Z",
    );
    signed(author, &m, Some(&data))
}

pub fn revoke_msg(author: &Party, id: &str) -> SignedMessage {
    let data = RevocationDoc::of(id).to_bytes();
    let m = record_message(
        &author.did,
        &cz_grants::protocol::default_protocol(),
        &["revocation"],
        Some(&data),
        None,
        "2027-01-15T08:00:00Z",
    );
    signed(author, &m, Some(&data))
}

/// A P1 write by `author` (`op` with `parent` for update and delete) at `path`, carrying `data`
/// as `format` (none for a delete).
pub fn op(
    author: &Party,
    op: &str,
    path: &[&str],
    parent: Option<&Cid>,
    data: Option<(&str, &[u8])>,
) -> SignedMessage {
    let mut m = json!({
        "op": op,
        "author": author.did,
        "protocol": {"uri": P1_URI, "hash": P1},
        "path": path,
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    if let Some(p) = parent {
        m["parent"] = json!(p.to_string());
    }
    if let Some((format, bytes)) = data {
        m["dataCid"] = json!(Cid::of(bytes).to_string());
        m["dataFormat"] = json!(format);
    }
    signed(author, &m, data.map(|(_, b)| b))
}

/// JSON-LD content with an inline context: `@id` `urn:example:<name>`, `ex:k` set to `k`, and
/// the given valid-time bounds (RFC 3339) as top-level members.
pub fn ld(name: &str, k: &str, valid: (Option<&str>, Option<&str>)) -> Vec<u8> {
    let mut v = json!({
        "@context": {"k": "https://example.com/v#k", "knows": {"@id": "https://example.com/v#knows", "@type": "@id"}},
        "@id": format!("urn:example:{name}"),
        "k": k,
        "knows": "urn:example:someone",
    });
    if let Some(f) = valid.0 {
        v["validFrom"] = json!(f);
    }
    if let Some(u) = valid.1 {
        v["validUntil"] = json!(u);
    }
    serde_json::to_vec(&v).unwrap()
}

pub fn admitted(o: &IngestOutcome) -> Cid {
    match o {
        IngestOutcome::Admitted { record, .. } => *record,
        other => panic!("expected an admission, got {other:?}"),
    }
}

/// An owner store under construction: the base inputs, the parties and the node clock.
pub struct World {
    pub store: OwnerStore,
    pub base: StaticInputs,
    pub owner: Party,
    pub a: Party,
    pub b: Party,
}

impl World {
    /// The world over a freshly created store of [`owner`], with the three parties imported.
    pub fn new(store: OwnerStore) -> World {
        let w = World {
            store,
            base: base(),
            owner: owner(),
            a: agent_a(),
            b: agent_b(),
        };
        for did in [w.owner.did.clone(), w.a.did.clone(), w.b.did.clone()] {
            let source = DidSource::Peer(&did);
            let sig = w
                .owner
                .key
                .sign(&import_request(&source), &mut rng(77))
                .unwrap();
            let out = import_did(
                &w.store,
                &OwnerSignature {
                    signer: &w.owner.did,
                    signature: &sig,
                },
                &source,
                T0,
            )
            .unwrap();
            assert!(matches!(out, ImportOutcome::Imported { .. }), "{out:?}");
        }
        w
    }

    pub fn send(&self, s: SignedMessage, t: NodeTime) -> IngestOutcome {
        let inputs = GrantInputs::load(&self.store, &self.base).unwrap();
        ingest(&self.store, s, &inputs, t).unwrap()
    }

    /// The authorization state queries judge visibility in now.
    pub fn authz(&self) -> State {
        let inputs = GrantInputs::load(&self.store, &self.base).unwrap();
        authz_state(&self.owner.did, &inputs)
    }

    pub fn query(&self, grant: Option<&str>, request: &Value, t: NodeTime) -> String {
        query_json(
            &self.store,
            &self.authz(),
            grant,
            &request.to_string(),
            ms(t),
        )
        .unwrap()
    }

    pub fn read(&self, grant: Option<&str>, id: &Cid, t: NodeTime) -> String {
        read_json(&self.store, &self.authz(), grant, &id.to_string(), ms(t)).unwrap()
    }

    pub fn subscribe(
        &self,
        grant: Option<&str>,
        t0: NodeTime,
        filter: QFilter,
    ) -> StoreSubscription {
        let authz = self.authz();
        let p = principal_of(&authz, grant).unwrap();
        StoreSubscription::open(&authz, p, ms(t0), filter)
    }

    pub fn poll(&self, sub: &mut StoreSubscription) -> Vec<String> {
        sub.poll(&self.store, &self.authz())
            .unwrap()
            .iter()
            .map(cz_query::api::event_string)
            .collect()
    }
}

/// The ids of the story's records and grants.
pub struct Story {
    pub g1: String,
    pub g2: String,
    pub early: Cid,
    pub n1: Cid,
    pub n2: Cid,
    pub n3: Cid,
    pub secret: Cid,
    pub n1b: Cid,
    pub n5: Cid,
    pub missing: Cid,
}

/// Runs the story and the requests over `store` (a fresh store of [`owner`]); the answer lines.
pub fn run(store: OwnerStore) -> Vec<String> {
    let w = World::new(store);
    let mut out: Vec<String> = Vec::new();
    let mut line = |label: &str, s: String| out.push(format!("{label}\t{}", digest(&s)));
    let story = build(&w, &mut line);
    requests(&w, &story, &mut line);
    out
}

/// Ingests the story into `w`, polling three subscriptions on the way (their events go to `line`).
pub fn build(w: &World, line: &mut dyn FnMut(&str, String)) -> Story {
    let o = &w.owner;
    // before the grant windows open: clipped for A (no history), visible to B (history)
    let early = admitted(&w.send(
        op(
            o,
            "create",
            &["notes", "a"],
            None,
            Some(("application/json", br#"{"early":true}"#)),
        ),
        at(-30 * 86_400_000),
    ));
    let g1v = grant(o, &w.a.did, read_scope(&["notes"], false));
    let g1 = id_of(&g1v);
    admitted(&w.send(grant_msg(o, &g1v), at(1_000)));
    let g2v = grant(o, &w.b.did, read_scope(&["notes", "a"], true));
    let g2 = id_of(&g2v);
    admitted(&w.send(grant_msg(o, &g2v), at(2_000)));

    let mut sub_a = w.subscribe(Some(&g1), at(2_500), QFilter::Any);
    let mut sub_b = w.subscribe(Some(&g2), at(2_500), QFilter::Any);
    let mut sub_k = w.subscribe(
        Some(&g1),
        at(2_500),
        QFilter::AttrEq {
            k: "https://example.com/v#k".into(),
            v: "x".into(),
        },
    );

    let n1 = admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some((
                "application/ld+json",
                &ld(
                    "n1",
                    "x",
                    (Some("2027-02-01T00:00:00Z"), Some("2027-03-01T00:00:00Z")),
                ),
            )),
        ),
        at(3_000),
    ));
    let n2 = admitted(&w.send(
        op(
            o,
            "create",
            &["notes", "a"],
            None,
            Some((
                "application/json",
                br#"{"validFrom":"2027-02-15T00:00:00Z","n":2}"#,
            )),
        ),
        at(4_000),
    ));
    let n3 = admitted(&w.send(
        op(
            o,
            "create",
            &["notes", "a"],
            None,
            Some(("application/ld+json", &ld("n3", "y", (None, None)))),
        ),
        at(5_000),
    ));
    line("poll a 1", w.poll(&mut sub_a).join(" "));
    line("poll b 1", w.poll(&mut sub_b).join(" "));
    line("poll k 1", w.poll(&mut sub_k).join(" "));
    let secret = admitted(&w.send(
        op(
            o,
            "create",
            &["secret"],
            None,
            Some(("application/json", br#"{"s":1}"#)),
        ),
        at(6_000),
    ));
    admitted(&w.send(op(o, "delete", &["notes", "a"], Some(&n3), None), at(7_000)));
    let n1b = admitted(&w.send(
        op(
            o,
            "update",
            &["notes"],
            Some(&n1),
            Some((
                "application/ld+json",
                &ld("n1", "z", (Some("2027-02-01T00:00:00Z"), None)),
            )),
        ),
        at(8_000),
    ));
    admitted(&w.send(revoke_msg(o, &g2), at(9_000)));
    let n5 = admitted(&w.send(
        op(
            o,
            "create",
            &["notes", "a"],
            None,
            Some(("application/ld+json", &ld("n5", "x", (None, None)))),
        ),
        at(10_000),
    ));
    line("poll a 2", w.poll(&mut sub_a).join(" "));
    line("poll b 2", w.poll(&mut sub_b).join(" "));
    line("poll k 2", w.poll(&mut sub_k).join(" "));
    line("poll b 3", w.poll(&mut sub_b).join(" "));

    let missing = Cid::of(b"no such record");
    Story {
        g1,
        g2,
        early,
        n1,
        n2,
        n3,
        secret,
        n1b,
        n5,
        missing,
    }
}

/// The fixed requests, at node time `at(20_000)`.
pub fn requests(w: &World, s: &Story, line: &mut dyn FnMut(&str, String)) {
    let t = at(20_000);
    let g1 = Some(s.g1.as_str());
    let g2 = Some(s.g2.as_str());
    line("owner all", w.query(None, &json!({}), t));
    line("owner limit 2", w.query(None, &json!({"limit": 2}), t));
    // follow the pages of a two-row query to the end
    let mut cursor = Value::Null;
    for k in 0..6 {
        let r = w.query(None, &json!({"limit": 2, "cursor": cursor}), t);
        let v: Value = serde_json::from_str(&r).unwrap();
        line(&format!("owner page {k}"), r);
        cursor = v["next"].clone();
        if cursor.is_null() {
            break;
        }
    }
    line(
        "owner asAt 6500",
        w.query(None, &json!({"asAt": ms(at(6_500))}), t),
    );
    line(
        "owner asAt future",
        w.query(None, &json!({"asAt": ms(at(30_000))}), t),
    );
    // 2027-02-20T00:00:00Z: inside n1's interval (it is retracted now), after n2's validFrom
    line(
        "owner asOf feb 20",
        w.query(None, &json!({"asOf": 1_803_081_600u64}), t),
    );
    line(
        "owner asOf feb 1",
        w.query(None, &json!({"asOf": 1_801_440_000u64}), t),
    );
    line(
        "owner attrEq k x",
        w.query(
            None,
            &json!({"filter": {"t": "attrEq", "k": "https://example.com/v#k", "v": "x"}}),
            t,
        ),
    );
    line(
        "owner pathUnder notes/a",
        w.query(
            None,
            &json!({"filter": {"t": "pathUnder", "p": ["notes", "a"]}}),
            t,
        ),
    );
    line(
        "owner not secret",
        w.query(
            None,
            &json!({"filter": {"t": "not", "f": {"t": "pathUnder", "p": ["secret"]}}}),
            t,
        ),
    );
    line("owner limit 0", w.query(None, &json!({"limit": 0}), t));
    line(
        "owner limit 1001",
        w.query(None, &json!({"limit": 1001}), t),
    );
    line(
        "owner limit 1000",
        w.query(None, &json!({"limit": 1000}), t),
    );
    line(
        "owner unknown field",
        w.query(None, &json!({"sort": "x"}), t),
    );
    line(
        "owner bad cursor",
        w.query(None, &json!({"cursor": "not-a-cursor"}), t),
    );
    line(
        "owner bad filter",
        w.query(None, &json!({"filter": {"t": "nope"}}), t),
    );
    line("owner read n1b", w.read(None, &s.n1b, t));
    line("owner read n3 (deleted)", w.read(None, &s.n3, t));
    line("owner read n1 (superseded)", w.read(None, &s.n1, t));
    line("owner read secret", w.read(None, &s.secret, t));

    line("a all", w.query(g1, &json!({}), t));
    line(
        "a asAt 6500",
        w.query(g1, &json!({"asAt": ms(at(6_500))}), t),
    );
    line("a read n2", w.read(g1, &s.n2, t));
    line("a read missing", w.read(g1, &s.missing, t));
    line("a read secret (invisible)", w.read(g1, &s.secret, t));
    line("a read n3 (retracted)", w.read(g1, &s.n3, t));
    line("a read early (out of window)", w.read(g1, &s.early, t));

    line("b all (revoked)", w.query(g2, &json!({}), t));
    line(
        "b all before revocation",
        w.query(g2, &json!({}), at(8_500)),
    );
    line("b read n5 (revoked)", w.read(g2, &s.n5, t));
    line(
        "unknown grant",
        w.query(Some("urn:uuid:nope"), &json!({}), t),
    );
    line(
        "unknown grant read",
        w.read(Some("urn:uuid:nope"), &s.n2, t),
    );
}

/// An answer as recorded: itself when short, else the CID of its bytes and their length (answers
/// that carry `did:peer` composite keys run to tens of kilobytes).
pub fn digest(s: &str) -> String {
    if s.len() <= 400 {
        s.to_string()
    } else {
        format!("{} ({} bytes)", Cid::of(s.as_bytes()), s.len())
    }
}

/// The expected lines, recorded by `CZ_QUERY_BLESS=1 cargo test -p cz-query --test store`.
pub const EXPECTED: &str = include_str!("expected.txt");
