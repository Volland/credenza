//! Protocols over an owner store, through ingest: install authors (task 2.2), DWN action rules
//! (2.4), custody downgrade and relay routing (2.5), retention in the type rules (2.6), open
//! inboxes (2.7), request and response pairs (2.8), shapes at ingest (2.9), predicate facts
//! (2.10), versions (2.11) and the system protocols (2.12).
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::store::*;
use common::*;
use cz_ingest::inspect;
use cz_ingest::{CompiledInputs, IngestOutcome, StaticInputs};
use cz_model::{
    Action, Cond, Custody, Decision, Filter, Grant, GrantKind, Host, Message, Record, Scope, Stage,
    State, Subject, Window, Witness,
};
use cz_protocol::{
    GRANTS_HASH, InstallError, InstallOutcome, Installed, PROTOCOLS_HASH, ProtocolError,
    ProtocolInputs, system,
};
use cz_store::NodeTime;
use cz_store::tiramemsu::Value as TmValue;
use serde_json::{Value, json};

const CHAT: &str = include_str!("fixtures/chat.json");
const WALLET: &str = include_str!("fixtures/wallet.json");

fn json_of(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn invalid_reason(e: &InstallError) -> (String, String) {
    match e {
        InstallError::Protocol(ProtocolError::Invalid(i)) => (i.pointer.clone(), i.reason.clone()),
        other => panic!("expected InvalidProtocol, got {other:?}"),
    }
}

/// A message of `p` under an installed protocol `hash`, with optional parent and recipient.
fn under(
    p: &Party,
    op: &str,
    uri: &str,
    hash: &str,
    path: &[&str],
    parent: Option<&cz_store::Cid>,
    recipient: Option<&str>,
) -> Value {
    let mut m = msg(&p.did, op, uri, hash, path);
    if let Some(c) = parent {
        m["parent"] = json!(c.to_string());
    }
    if let Some(r) = recipient {
        m["recipient"] = json!(r);
    }
    m
}

fn json_data(p: &Party, m: Value, body: &Value) -> cz_ingest::SignedMessage {
    let data = serde_json::to_vec(body).unwrap();
    signed(p, &with_data(m, "application/json", &data), Some(&data))
}

/// The integer `predicate` of `record`, if any.
fn int_of(env: &Env, record: &cz_store::Cid, predicate: &str) -> Option<i64> {
    let view = env.store.db().now();
    let s = view
        .encode(&TmValue::iri(cz_store::vocab::record_iri(record)))
        .unwrap()?;
    let p = view.encode(&TmValue::iri(predicate)).unwrap()?;
    view.triples(Some(s), Some(p), None)
        .unwrap()
        .into_iter()
        .find_map(|t| match view.decode(t.o).unwrap() {
            TmValue::Int(x) => Some(x),
            _ => None,
        })
}

// --- 2.1 identity ------------------------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#Protocol identity is URI plus hash#Message naming only a URI]]
#[test]
fn identity_message_naming_only_a_uri_is_malformed() {
    let env = Env::new();
    let h = env.install(&json_of(CHAT));
    let o = &env.owner;
    let mut m = msg(
        &o.did,
        "create",
        "https://example.org/chat",
        &h,
        &["thread"],
    );
    m["protocol"] = json!({"uri": "https://example.org/chat"});
    assert_eq!(
        refused(&env.ingest_with(signed(o, &m, None), &empty(), T0)).1,
        "malformed-message"
    );
    // Named with its hash, the same message is admitted.
    let m = msg(
        &o.did,
        "create",
        "https://example.org/chat",
        &h,
        &["thread"],
    );
    admitted(&env.ingest_with(signed(o, &m, None), &empty(), T0));
}

// --- 2.2 install authors -----------------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#Protocols are owner-signed records#Owner installs a protocol]]
#[test]
fn install_author_owner_installs_a_protocol() {
    let env = Env::new();
    let chat = json_of(CHAT);
    let hash = cz_protocol::protocol_hash(&chat).unwrap();
    let out = env.install_with(&chat, &empty(), T0).unwrap();
    let InstallOutcome::Installed {
        record,
        uri,
        hash: h,
    } = out
    else {
        panic!("{out:?}");
    };
    assert_eq!(
        (uri.as_str(), h.as_str()),
        ("https://example.org/chat", hash.as_str())
    );
    let r = inspect::record(&env.store, &record).unwrap().unwrap();
    assert_eq!(r.protocol.as_deref(), Some(PROTOCOLS_HASH));
    assert_eq!(r.admitted_protocol.as_deref(), Some(PROTOCOLS_HASH));
    assert_eq!(r.author.as_deref(), Some(env.owner.did.as_str()));
    let installed = env.installed();
    let c = installed.current("https://example.org/chat").unwrap();
    assert_eq!(c.hash, hash);
    assert!(installed.model_protocols().iter().any(|p| p.hash == hash));
    // The same install again is idempotent.
    assert!(matches!(
        env.install_with(&chat, &empty(), T0).unwrap(),
        InstallOutcome::Existing { .. }
    ));
}

// @tg: verifies:: [[openspec:protocol-definitions#Protocols are owner-signed records#Agent tries to install]]
#[test]
fn install_author_agent_with_a_write_grant_is_refused() {
    let env = Env::new();
    let a = agent();
    env.import_peer(&a.did);
    let base = StaticInputs::builder()
        .relationship(&a.did)
        .grant(Grant {
            id: "g-agent".into(),
            kind: GrantKind::Delegation,
            issuer: env.owner.did.clone(),
            grantee: a.did.clone(),
            scope: Scope {
                protocol: PROTOCOLS_HASH.into(),
                path: vec![],
                actions: vec![Action::Create, Action::Update, Action::Delete],
                window: Window {
                    start: 0,
                    stop: None,
                },
                depth: 1,
                history: false,
                condition: Cond::Always,
                filter: Filter::Any,
            },
            parent: None,
            proof_ok: true,
        })
        .build()
        .unwrap();
    let err =
        cz_protocol::install(&env.store, install_msg(&a, &json_of(CHAT)), &base, T0).unwrap_err();
    assert_eq!(
        err,
        InstallError::Refused {
            stage: Stage::Admission,
            rule: "install-not-owner".into()
        }
    );
    assert!(
        env.installed()
            .current("https://example.org/chat")
            .is_none()
    );
}

#[test]
fn install_author_node_vid_is_refused() {
    let env = Env::new();
    let n = node();
    env.import_peer(&n.did);
    let err = cz_protocol::install(
        &env.store,
        install_msg(&n, &json_of(CHAT)),
        &related(&[&n.did]),
        T0,
    )
    .unwrap_err();
    assert_eq!(
        err,
        InstallError::Refused {
            stage: Stage::Admission,
            rule: "install-not-owner".into()
        }
    );
}

#[test]
fn install_author_owner_with_an_invalid_document_gets_its_error() {
    let env = Env::new();
    let mut d = json_of(CHAT);
    d["structure"]["thread"]["$admin"] = json!(true);
    let e = env.install_with(&d, &empty(), T0).unwrap_err();
    let (pointer, reason) = invalid_reason(&e);
    assert_eq!(pointer, "/structure/thread/$admin");
    assert!(reason.contains("$admin"));
    assert!(
        env.installed()
            .current("https://example.org/chat")
            .is_none()
    );
}

// --- 2.4 structure and $actions ----------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#Structure and actions follow DWN semantics#Author of the thread may reply]]
#[test]
fn actions_author_of_the_thread_may_reply() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let h = env.install(&json_of(CHAT));
    let uri = "https://example.org/chat";
    let base = related(&[&b.did]);
    let t = admitted(&env.ingest_with(
        signed(
            &b,
            &under(&b, "create", uri, &h, &["thread"], None, None),
            None,
        ),
        &base,
        T0,
    ));
    match env.ingest_with(
        signed(
            &b,
            &under(&b, "create", uri, &h, &["thread", "reply"], Some(&t), None),
            None,
        ),
        &base,
        later(T0, 1),
    ) {
        IngestOutcome::Admitted { witness, record } => {
            assert_eq!(
                witness,
                Witness::ProtocolAction {
                    path: vec!["thread".into(), "reply".into()],
                    ix: 0
                }
            );
            let r = inspect::record(&env.store, &record).unwrap().unwrap();
            assert_eq!(r.parent, Some(t.to_string()));
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:protocol-definitions#Structure and actions follow DWN semantics#Recipient role]]
#[test]
fn actions_recipient_role() {
    let c = compiled(&json_of(CHAT));
    let (owner, alice, bob) = ("did:o", "did:a", "did:b");
    let rec =
        |id: &str, path: &[&str], author: &str, recipient: Option<&str>, parent: Option<&str>| {
            Record {
                id: id.into(),
                protocol: c.hash.clone(),
                path: path.iter().map(|s| (*s).to_string()).collect(),
                author: author.into(),
                recipient: recipient.map(Into::into),
                parent: parent.map(Into::into),
                added_at: 1,
            }
        };
    let state = |records: Vec<Record>| State {
        owner: owner.into(),
        protocols: vec![c.protocol.clone()],
        grants: vec![],
        revoked: vec![],
        records,
        relationships: vec![alice.into(), bob.into()],
        facts: vec![],
        max_depth: 4,
    };
    let read = Message {
        author: bob.into(),
        sender: bob.into(),
        sealed_to: Custody::Node,
        protocol: c.hash.clone(),
        path: vec!["thread".into(), "reply".into()],
        action: Action::Read,
        recipient: None,
        parent: Some("t1".into()),
        grant: None,
        at: 10,
        author_sig_ok: true,
    };
    let thread = rec("t1", &["thread"], alice, None, None);
    // Without a participant record naming Bob, nothing admits his read.
    assert!(matches!(
        cz_authz::decide(&state(vec![thread.clone()]), &vec![], &read),
        Decision::Refuse { .. }
    ));
    let participant = rec(
        "p1",
        &["thread", "participant"],
        alice,
        Some(bob),
        Some("t1"),
    );
    assert_eq!(
        cz_authz::decide(&state(vec![thread, participant]), &vec![], &read),
        Decision::Admit {
            w: Witness::ProtocolAction {
                path: vec!["thread".into(), "reply".into()],
                ix: 1
            }
        }
    );
}

/// The same role rule through ingest: the participant Carol creates a reply under it.
#[test]
fn actions_role_admits_a_create_through_ingest() {
    let env = Env::new();
    let (b, c) = (bob(), party(3));
    env.import_peer(&b.did);
    env.import_peer(&c.did);
    let h = env.install(&json_of(CHAT));
    let uri = "https://example.org/chat";
    let base = related(&[&b.did, &c.did]);
    let t = admitted(&env.ingest_with(
        signed(
            &b,
            &under(&b, "create", uri, &h, &["thread"], None, None),
            None,
        ),
        &base,
        T0,
    ));
    // Carol is no participant yet.
    let reply = under(&c, "create", uri, &h, &["thread", "reply"], Some(&t), None);
    assert_eq!(
        refused(&env.ingest_with(signed(&c, &reply, None), &base, later(T0, 1))),
        (Stage::Admission, "no-authority".to_string())
    );
    admitted(&env.ingest_with(
        signed(
            &b,
            &under(
                &b,
                "create",
                uri,
                &h,
                &["thread", "participant"],
                Some(&t),
                Some(&c.did),
            ),
            None,
        ),
        &base,
        later(T0, 2),
    ));
    let mut reply2 = reply.clone();
    reply2["dateCreated"] = json!("2027-01-15T08:00:01Z");
    match env.ingest_with(signed(&c, &reply2, None), &base, later(T0, 3)) {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(
            witness,
            Witness::ProtocolAction {
                path: vec!["thread".into(), "reply".into()],
                ix: 1
            }
        ),
        other => panic!("{other:?}"),
    }
}

// --- 2.5 custody ---------------------------------------------------------------------------------

fn notes(custody: &str) -> Value {
    doc(
        "https://example.org/notes",
        json!({"notes": {
            "$actions": [{"who": "anyone", "can": ["create"]}],
            "dataFormats": ["application/json"],
            "custody": custody,
        }}),
    )
}

// @tg: verifies:: [[openspec:protocol-definitions#Custody is declared per type#Custody downgrade without override]]
#[test]
fn custody_downgrade_without_override() {
    let env = Env::new();
    let v1 = env.install(&notes("owner"));
    let mut v2 = notes("node");
    v2["supersedes"] = json!(v1);
    let e = env.install_with(&v2, &empty(), T0).unwrap_err();
    let (pointer, reason) = invalid_reason(&e);
    assert_eq!(reason, "custody-downgrade");
    assert_eq!(pointer, "/structure/notes/custody");
    assert_eq!(
        env.installed()
            .current("https://example.org/notes")
            .unwrap()
            .hash,
        v1
    );
    // Listed in allowCustodyChange, the same version installs and becomes current.
    v2["allowCustodyChange"] = json!(["notes"]);
    let h2 = env.install(&v2);
    let installed = env.installed();
    assert_eq!(
        installed.current("https://example.org/notes").unwrap().hash,
        h2
    );
    assert!(installed.is_retired(&v1));
}

fn relay_base(owner: &str, node: &str, b: &str, delegated: Option<&str>) -> StaticInputs {
    let mut builder = StaticInputs::builder().relationship(b).host(Host::Relay);
    if let Some(hash) = delegated {
        builder = builder.grant(Grant {
            id: "g-node".into(),
            kind: GrantKind::Delegation,
            issuer: owner.into(),
            grantee: node.into(),
            scope: Scope {
                protocol: hash.into(),
                path: vec!["credential".into()],
                actions: vec![Action::Process],
                window: Window {
                    start: 0,
                    stop: None,
                },
                depth: 0,
                history: false,
                condition: Cond::Always,
                filter: Filter::Any,
            },
            parent: None,
            proof_ok: true,
        });
    }
    builder.build().unwrap()
}

// @tg: verifies:: [[openspec:protocol-definitions#Custody is declared per type#Node type without delegation]]
#[test]
fn custody_node_type_without_delegation_routes_to_the_owner() {
    let env = Env::new();
    let (b, n) = (bob(), node());
    env.import_peer(&b.did);
    let h = env.install(&json_of(WALLET));
    let uri = "https://example.org/wallet";
    let installed = env.installed();
    let m = under(
        &b,
        "create",
        uri,
        &h,
        &["credential"],
        None,
        Some(&env.owner.did),
    );
    // No delegation: the relay keeps a receipt only.
    let base = relay_base(&env.owner.did, &n.did, &b.did, None);
    let inputs = ProtocolInputs::new(&env.store, &installed, &base)
        .unwrap()
        .relay(&env.owner.did, &n.did, T0);
    let out = cz_ingest::ingest(&env.store, signed(&b, &m, None), &inputs, T0).unwrap();
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");
    // A delegation covering `credential` with `process`: the relay projects it.
    let base = relay_base(&env.owner.did, &n.did, &b.did, Some(&h));
    let inputs = ProtocolInputs::new(&env.store, &installed, &base)
        .unwrap()
        .relay(&env.owner.did, &n.did, T0);
    let mut m2 = m.clone();
    m2["dateCreated"] = json!("2027-01-15T08:00:01Z");
    admitted(&cz_ingest::ingest(&env.store, signed(&b, &m2, None), &inputs, T0).unwrap());
    // On the core the delegation does not matter.
    assert_eq!(
        inputs
            .type_rules(&h, &["request".to_string()])
            .unwrap()
            .custody,
        Custody::Owner
    );
}

// --- 2.6 retention -------------------------------------------------------------------------------

#[test]
fn retention_reaches_ingest_type_rules() {
    let c = compiled(&json_of(CHAT));
    let reply = c.type_spec(&["thread".into(), "reply".into()]).unwrap();
    assert_eq!(
        cz_protocol::type_rules(reply).retention,
        cz_store::Retention::Ttl(std::time::Duration::from_secs(30 * 86_400))
    );
    let w = compiled(&json_of(WALLET));
    let cred = w.type_spec(&["credential".into()]).unwrap();
    assert_eq!(
        cz_protocol::type_rules(cred).retention,
        cz_store::Retention::UntilAck
    );
}

// --- 2.7 open inboxes ------------------------------------------------------------------------------

fn inbox_doc() -> Value {
    doc(
        "https://example.org/inbox",
        json!({"inbox": {"$actions": [], "inbox": "open", "dataFormats": ["application/json"]}}),
    )
}

// @tg: verifies:: [[openspec:protocol-definitions#Open inboxes still need a relationship#Stranger writes to an open inbox]]
#[test]
fn open_inbox_stranger_is_refused() {
    let env = Env::new();
    let s = party(9);
    env.import_peer(&s.did);
    let h = env.install(&inbox_doc());
    let m = under(
        &s,
        "create",
        "https://example.org/inbox",
        &h,
        &["inbox"],
        None,
        None,
    );
    assert_eq!(
        refused(&env.ingest_with(json_data(&s, m, &json!({"hi": 1})), &empty(), T0)),
        (Stage::Envelope, "relationship-required".to_string())
    );
}

// @tg: verifies:: [[openspec:protocol-definitions#Open inboxes still need a relationship#Related party writes to an open inbox]]
#[test]
fn open_inbox_related_party_is_admitted() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let h = env.install(&inbox_doc());
    let m = under(
        &b,
        "create",
        "https://example.org/inbox",
        &h,
        &["inbox"],
        None,
        None,
    );
    match env.ingest_with(json_data(&b, m, &json!({"hi": 1})), &related(&[&b.did]), T0) {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(
            witness,
            Witness::ProtocolAction {
                path: vec!["inbox".into()],
                ix: 0
            }
        ),
        other => panic!("{other:?}"),
    }
}

// --- 2.8 request and response ------------------------------------------------------------------

const HOUR: i64 = 3_600_000;

struct Rr {
    env: Env,
    hash: String,
    bob: Party,
    request: cz_store::Cid,
}

/// The owner's request to Bob at `T0` (wallet `request`, `response: {path: request/answer, ttl: PT1H}`).
fn request() -> Rr {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let hash = env.install(&json_of(WALLET));
    let o = &env.owner;
    let m = under(
        o,
        "create",
        "https://example.org/wallet",
        &hash,
        &["request"],
        None,
        Some(&b.did),
    );
    let request = admitted(&env.ingest_with(json_data(o, m, &json!({"q": "age?"})), &empty(), T0));
    Rr {
        env,
        hash,
        bob: b,
        request,
    }
}

fn answer(rr: &Rr, at: NodeTime) -> IngestOutcome {
    let b = &rr.bob;
    let m = under(
        b,
        "create",
        "https://example.org/wallet",
        &rr.hash,
        &["request", "answer"],
        Some(&rr.request),
        None,
    );
    rr.env.ingest_with(
        json_data(b, m, &json!({"a": at.0})),
        &related(&[&b.did]),
        at,
    )
}

fn timeouts(rr: &Rr, now: NodeTime) -> u64 {
    cz_protocol::record_timeouts(&rr.env.store, &rr.env.installed(), now).unwrap()
}

// @tg: verifies:: [[openspec:protocol-definitions#Request and response pairs#Reply in time]]
#[test]
fn request_response_reply_in_time() {
    let rr = request();
    let reply = admitted(&answer(&rr, later(T0, 10 * 60_000)));
    let r = inspect::record(&rr.env.store, &reply).unwrap().unwrap();
    assert_eq!(r.parent, Some(rr.request.to_string()));
    assert_eq!(timeouts(&rr, later(T0, 2 * HOUR)), 0);
    assert_eq!(
        int_of(&rr.env, &rr.request, cz_ingest::vocab::TIMED_OUT),
        None
    );
}

// @tg: verifies:: [[openspec:protocol-definitions#Request and response pairs#Deadline passes]]
#[test]
fn request_response_deadline_passes() {
    let rr = request();
    assert_eq!(timeouts(&rr, later(T0, HOUR - 1)), 0);
    assert_eq!(timeouts(&rr, later(T0, HOUR)), 1);
    assert_eq!(
        int_of(&rr.env, &rr.request, cz_ingest::vocab::TIMED_OUT),
        Some(T0.0 + HOUR)
    );
    // Written once.
    assert_eq!(timeouts(&rr, later(T0, 3 * HOUR)), 0);
}

// @tg: verifies:: [[openspec:protocol-definitions#Request and response pairs#Late reply]]
#[test]
fn request_response_late_reply() {
    let rr = request();
    assert_eq!(timeouts(&rr, later(T0, HOUR)), 1);
    match answer(&rr, later(T0, HOUR + 5)) {
        IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "reply-after-timeout")
            );
            assert!(!receipt.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

/// A reply at the deadline is late even before `timedOut` is written.
#[test]
fn request_response_reply_at_the_deadline_is_late() {
    let rr = request();
    assert_eq!(
        refused(&answer(&rr, later(T0, HOUR))),
        (Stage::Admission, "reply-after-timeout".to_string())
    );
    admitted(&answer(&rr, later(T0, HOUR - 1)));
}

// --- 2.9 shapes at ingest ----------------------------------------------------------------------

fn person_doc(shapes: Value) -> Value {
    doc(
        "https://example.org/people",
        json!({"person": {
            "$actions": [{"who": "anyone", "can": ["create"]}],
            "dataFormats": ["application/ld+json"],
            "shapes": shapes,
        }}),
    )
}

fn person(name: Option<&str>) -> Vec<u8> {
    let mut p = json!({
        "@context": {"@vocab": "https://schema.org/"},
        "@id": "urn:example:alice",
        "@type": "Person",
    });
    if let Some(n) = name {
        p["name"] = json!(n);
    }
    serde_json::to_vec(&p).unwrap()
}

// @tg: verifies:: [[openspec:protocol-definitions#Shapes use a closed SHACL subset#Missing required property]]
#[test]
fn shapes_missing_required_property() {
    let env = Env::new();
    let h = env.install(&person_doc(json!([{
        "id": "https://example.org/shapes/PersonShape",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": "schema:name", "sh:minCount": 1, "sh:datatype": "xsd:string"}],
    }])));
    let o = &env.owner;
    let send = |data: Vec<u8>, at| {
        let m = with_data(
            under(
                o,
                "create",
                "https://example.org/people",
                &h,
                &["person"],
                None,
                None,
            ),
            "application/ld+json",
            &data,
        );
        env.ingest_with(signed(o, &m, Some(&data)), &empty(), at)
    };
    match send(person(None), T0) {
        IngestOutcome::Refused {
            stage, rule, error, ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "shape-violation")
            );
            assert_eq!(
                error.as_deref(),
                Some("https://example.org/shapes/PersonShape")
            );
        }
        other => panic!("{other:?}"),
    }
    admitted(&send(person(Some("Alice")), later(T0, 1)));
}

// @tg: verifies:: [[openspec:protocol-definitions#Shapes use a closed SHACL subset#Regex feature]]
#[test]
fn shapes_regex_feature_fails_install() {
    let env = Env::new();
    let d = person_doc(json!([{
        "id": "https://example.org/shapes/PersonShape",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": "schema:name", "sh:pattern": "^A"}],
    }]));
    match env.install_with(&d, &empty(), T0).unwrap_err() {
        InstallError::Protocol(ProtocolError::UnsupportedShape(u)) => {
            assert_eq!(u.feature, "sh:pattern");
        }
        other => panic!("{other:?}"),
    }
    assert!(
        env.installed()
            .current("https://example.org/people")
            .is_none()
    );
}

#[test]
fn shapes_budget_refuses_at_ingest() {
    let env = Env::new();
    let h = env.install(&person_doc(json!([{
        "id": "https://example.org/shapes/PersonShape",
        "sh:targetClass": "schema:Person",
        "sh:property": [{"sh:path": "schema:name", "sh:minCount": 1}],
    }])));
    let installed = env.installed().with_shape_budget(1);
    let base = empty();
    let inputs = ProtocolInputs::new(&env.store, &installed, &base).unwrap();
    let o = &env.owner;
    let data = person(Some("Alice"));
    let m = with_data(
        under(
            o,
            "create",
            "https://example.org/people",
            &h,
            &["person"],
            None,
            None,
        ),
        "application/ld+json",
        &data,
    );
    let out = cz_ingest::ingest(&env.store, signed(o, &m, Some(&data)), &inputs, T0).unwrap();
    assert_eq!(
        refused(&out),
        (Stage::Admission, "shape-budget".to_string())
    );
}

// --- 2.10 predicates -------------------------------------------------------------------------------

const ACCREDITED: &str = "https://example.org/vocab#accredited";

fn registry_doc() -> Value {
    let mut d = doc(
        "https://example.org/registry",
        json!({
            "accreditation": {
                "$actions": [],
                "dataFormats": ["application/vc"],
                "contexts": {
                    "https://www.w3.org/ns/credentials/v2": "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734"
                },
            },
            "note": {"$actions": [], "dataFormats": ["application/json"]},
        }),
    );
    d["predicates"] = json!({"trustedIssuer": {
        "subject": "?a",
        "union": [{"where": [{"s": "?a", "p": ACCREDITED, "o": "?x"}]}],
    }});
    d
}

// @tg: verifies:: [[openspec:protocol-definitions#Named predicates are bounded queries#Trusted issuer predicate]]
#[test]
fn predicates_trusted_issuer_reaches_decide() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let h = env.install(&registry_doc());
    let uri = "https://example.org/registry";
    // Bob writes `note` only under a grant whose condition is the fact trustedIssuer(author).
    let base = StaticInputs::builder()
        .relationship(&b.did)
        .grant(Grant {
            id: "g-trusted".into(),
            kind: GrantKind::Delegation,
            issuer: env.owner.did.clone(),
            grantee: b.did.clone(),
            scope: Scope {
                protocol: h.clone(),
                path: vec!["note".into()],
                actions: vec![Action::Create],
                window: Window {
                    start: 0,
                    stop: None,
                },
                depth: 0,
                history: false,
                condition: Cond::Fact {
                    pred: "trustedIssuer".into(),
                    who: Subject::Author,
                },
                filter: Filter::Any,
            },
            parent: None,
            proof_ok: true,
        })
        .build()
        .unwrap();
    let note = |at: &str| {
        let mut m = under(&b, "create", uri, &h, &["note"], None, None);
        m["grant"] = json!("g-trusted");
        m["dateCreated"] = json!(at);
        json_data(&b, m, &json!({"n": at}))
    };
    assert_eq!(
        refused(&env.ingest_with(note("2027-01-15T08:00:00Z"), &base, T0)),
        (Stage::Admission, "no-authority".to_string())
    );
    // A verified credential names Bob as accredited.
    let vc = hybrid(
        &json!({
            "@context": [CREDENTIALS_V2, {"accredited": ACCREDITED}],
            "type": ["VerifiableCredential"],
            "issuer": issuer_key(40),
            "credentialSubject": {"id": b.did, "accredited": true},
        }),
        40,
    );
    let data = serde_json::to_vec(&vc).unwrap();
    let o = &env.owner;
    let m = with_data(
        under(o, "create", uri, &h, &["accreditation"], None, None),
        "application/vc",
        &data,
    );
    admitted(&env.ingest_with(signed(o, &m, Some(&data)), &empty(), later(T0, 1)));
    let installed = env.installed();
    let inputs = ProtocolInputs::new(&env.store, &installed, &base).unwrap();
    assert!(
        inputs
            .facts()
            .contains(&("trustedIssuer".to_string(), b.did.clone()))
    );
    match cz_ingest::ingest(
        &env.store,
        note("2027-01-15T08:00:02Z"),
        &inputs,
        later(T0, 2),
    )
    .unwrap()
    {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(
            witness,
            Witness::GrantChain {
                ids: vec!["g-trusted".into()]
            }
        ),
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:protocol-definitions#Named predicates are bounded queries#Recursive predicate]]
#[test]
fn predicates_recursive_predicate_fails_install() {
    let env = Env::new();
    let mut d = registry_doc();
    d["predicates"] = json!({
        "a": {"subject": "?x", "union": [{"where": [{"predicate": "b", "arg": "?x"}]}]},
        "b": {"subject": "?x", "union": [{"where": [{"predicate": "a", "arg": "?x"}]}]},
    });
    let (_, reason) = invalid_reason(&env.install_with(&d, &empty(), T0).unwrap_err());
    assert!(reason.contains("recursion"), "{reason}");
    assert!(
        env.installed()
            .current("https://example.org/registry")
            .is_none()
    );
}

// --- 2.11 versions ---------------------------------------------------------------------------------

fn journal(formats: &[&str], supersedes: Option<&str>) -> Value {
    let mut d = doc(
        "https://example.org/journal",
        json!({"entry": {
            "$actions": [{"who": "anyone", "can": ["create"]}],
            "dataFormats": formats,
        }}),
    );
    if let Some(s) = supersedes {
        d["supersedes"] = json!(s);
    }
    d
}

fn entry(env: &Env, hash: &str, n: i64) -> IngestOutcome {
    let o = &env.owner;
    let m = under(
        o,
        "create",
        "https://example.org/journal",
        hash,
        &["entry"],
        None,
        None,
    );
    env.ingest_with(json_data(o, m, &json!({"n": n})), &empty(), later(T0, n))
}

// @tg: verifies:: [[openspec:protocol-definitions#New versions apply to new messages only#Old records are kept]]
#[test]
fn versions_old_records_are_kept() {
    let env = Env::new();
    let v1 = env.install(&journal(&["application/json"], None));
    let records: Vec<cz_store::Cid> = (0..40).map(|n| admitted(&entry(&env, &v1, n))).collect();
    // Version 2 no longer accepts JSON: the old records are not re-validated.
    let v2 = env.install(&journal(&["text/plain"], Some(&v1)));
    assert_ne!(v1, v2);
    for r in &records {
        let s = inspect::record(&env.store, r).unwrap().unwrap();
        assert_eq!(s.protocol.as_deref(), Some(v1.as_str()));
        assert_eq!(s.admitted_protocol.as_deref(), Some(v1.as_str()));
        assert_eq!(s.replaced_by, None);
    }
    // Reads continue under version 1: it stays among the protocols decide sees.
    let installed = env.installed();
    assert!(installed.get(&v1).is_some());
    assert!(installed.model_protocols().iter().any(|p| p.hash == v1));
    assert_eq!(
        installed
            .current("https://example.org/journal")
            .unwrap()
            .hash,
        v2
    );
}

// @tg: verifies:: [[openspec:protocol-definitions#New versions apply to new messages only#Write under the retired version]]
#[test]
fn versions_write_under_the_retired_version() {
    let env = Env::new();
    let v1 = env.install(&journal(&["application/json"], None));
    admitted(&entry(&env, &v1, 0));
    let v2 = env.install(&journal(&["application/json", "text/plain"], Some(&v1)));
    assert_eq!(
        refused(&entry(&env, &v1, 1)),
        (Stage::Admission, "protocol-retired".to_string())
    );
    admitted(&entry(&env, &v2, 2));
}

#[test]
fn versions_conflicts_are_invalid() {
    let env = Env::new();
    let v1 = env.install(&journal(&["application/json"], None));
    // The same URI without supersedes.
    let (pointer, _) = invalid_reason(
        &env.install_with(&journal(&["text/plain"], None), &empty(), T0)
            .unwrap_err(),
    );
    assert_eq!(pointer, "/supersedes");
    // Superseding an unknown hash.
    let (pointer, _) = invalid_reason(
        &env.install_with(&journal(&["text/plain"], Some("zQmUnknown")), &empty(), T0)
            .unwrap_err(),
    );
    assert_eq!(pointer, "/supersedes");
    let v2 = env.install(&journal(&["text/plain"], Some(&v1)));
    // Superseding a retired version.
    let (pointer, reason) = invalid_reason(
        &env.install_with(&journal(&["image/png"], Some(&v1)), &empty(), T0)
            .unwrap_err(),
    );
    assert_eq!(pointer, "/supersedes");
    assert!(reason.contains("already superseded"), "{reason}");
    assert_eq!(
        env.installed()
            .current("https://example.org/journal")
            .unwrap()
            .hash,
        v2
    );
}

// --- 2.12 system protocols ------------------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#System protocols are built in#Built-ins exist in a new store]]
#[test]
fn system_builtins_exist_in_a_new_store() {
    let env = Env::new();
    let installed = env.installed();
    for (uri, hash, bytes) in system::SYSTEM_DOCS {
        let v: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(cz_protocol::protocol_hash(&v).unwrap(), hash, "{uri}");
        let c = installed.current(uri).unwrap();
        assert_eq!(c.hash, hash);
        for t in &c.protocol.rules {
            assert_eq!(t.custody, Custody::Node, "{uri} {:?}", t.path);
            assert!(t.actions.is_empty(), "{uri}: owner-only");
        }
    }
    assert_eq!(
        installed
            .protocols
            .iter()
            .filter(|p| p.record.is_none())
            .count(),
        5
    );
    assert_eq!(Installed::system_only().protocols.len(), 5);
}

// @tg: verifies:: [[openspec:protocol-definitions#System protocols are built in#Override attempt]]
#[test]
fn system_override_attempt() {
    let env = Env::new();
    let mut d = doc(
        "https://example.org/mygrants",
        json!({"grant": ty(json!([]))}),
    );
    d["supersedes"] = json!(GRANTS_HASH);
    let (pointer, _) = invalid_reason(&env.install_with(&d, &empty(), T0).unwrap_err());
    assert_eq!(pointer, "/supersedes");
    // Nor can a document take a system URI.
    let d = doc("credenza:grants", json!({"grant": ty(json!([]))}));
    let (pointer, _) = invalid_reason(&env.install_with(&d, &empty(), T0).unwrap_err());
    assert_eq!(pointer, "/uri");
    assert_eq!(
        env.installed().current("credenza:grants").unwrap().hash,
        GRANTS_HASH
    );
}

#[test]
fn system_protocols_are_owner_only() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let m = msg(
        &b.did,
        "create",
        "credenza:policy",
        cz_protocol::POLICY_HASH,
        &["policy"],
    );
    assert_eq!(
        refused(&env.ingest_with(signed(&b, &m, None), &related(&[&b.did]), T0)),
        (Stage::Admission, "no-authority".to_string())
    );
    let o = &env.owner;
    let m = msg(
        &o.did,
        "create",
        "credenza:policy",
        cz_protocol::POLICY_HASH,
        &["policy"],
    );
    match env.ingest_with(signed(o, &m, None), &empty(), T0) {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(witness, Witness::Owner),
        other => panic!("{other:?}"),
    }
}

/// Uninstalling is a delete of the install record; one of a system protocol has no record.
#[test]
fn system_protocol_install_records_cannot_be_updated() {
    let env = Env::new();
    let o = &env.owner;
    let data = serde_json::to_vec(&json_of(CHAT)).unwrap();
    let rec = match env.install_with(&json_of(CHAT), &empty(), T0).unwrap() {
        InstallOutcome::Installed { record, .. } => record,
        other => panic!("{other:?}"),
    };
    let mut m = with_data(
        msg(
            &o.did,
            "update",
            "credenza:protocols",
            PROTOCOLS_HASH,
            &["protocol"],
        ),
        "application/ld+json",
        &data,
    );
    m["parent"] = json!(rec.to_string());
    let out = env.ingest_with(signed(o, &m, Some(&data)), &empty(), T0);
    assert_eq!(refused(&out).1, "invalid-protocol");
}
