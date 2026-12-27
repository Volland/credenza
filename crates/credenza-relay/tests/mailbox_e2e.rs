//! The mailbox end to end on the relay (m2-mailbox task 6.2, design "Evidence"): grants issued
//! and revoked through ordinary signed writes, messages arriving through the relay's ingest, and
//! the mailbox operated through `Relay::mailbox_apply`, its ticks and its subscriptions.
//!
//! - two agents compete for one owner's entries; one agent's grant is revoked mid-lease and the
//!   other claims at once;
//! - the owner never fetches an opaque entry and its blob expires after `unfetchedTtl`;
//! - a request times out and its late reply is refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use credenza::{
    CompositeKey, GrantSpec, data_cid, peer_did, protocol_hash, signed_grant_write, signed_message,
    signed_revocation_write,
};
use credenza_relay::quota::{Arrival, DAY_MS};
use credenza_relay::router::Held;
use cz_ingest::IngestOutcome;
use cz_model::mailbox::{AckTarget, Entry, Kind, Op, PullFilter, Reply};
use cz_model::{Grant, Stage, Time};
use cz_store::{NodeTime, StoreError};

const Q_URI: &str = "https://example.org/q";
const HOUR: i64 = 3_600_000;

/// Q: `request` anyone may create, answered at `request/answer` within an hour; node custody.
fn q_doc() -> String {
    format!(
        r#"{{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "{Q_URI}", "structure": {{
    "request": {{"$actions": [{{"who": "anyone", "can": ["create"]}}],
                "dataFormats": ["application/json"], "custody": "node",
                "response": {{"path": "request/answer", "ttl": "PT1H"}},
                "answer": {{"$actions": [{{"who": "anyone", "can": ["create"]}}],
                           "dataFormats": ["application/json"], "custody": "node"}}}}}}}}"#
    )
}

fn t(n: i64) -> Time {
    u64::try_from(n).unwrap()
}

/// A signed `create` by `author` at `path` of `(uri, hash)`, with an optional parent record.
fn create(
    key: &CompositeKey,
    author: &str,
    proto: (&str, &str),
    path: &[&str],
    parent: Option<&str>,
    data: &[u8],
) -> Vec<u8> {
    let mut m = serde_json::json!({
        "op": "create",
        "author": author,
        "protocol": {"uri": proto.0, "hash": proto.1},
        "path": path,
        "dateCreated": "2027-01-15T08:00:00Z",
        "dataCid": data_cid(data),
        "dataFormat": "application/json",
    });
    if let Some(p) = parent {
        m["parent"] = serde_json::json!(p);
    }
    let m = m.to_string();
    signed_message(&m, &key.sign_message(&m).unwrap(), Some(data)).unwrap()
}

struct World {
    h: Hosted,
    q: String,
    agent_a: String,
    agent_b: String,
    grant_a: Grant,
    grant_b: Grant,
}

impl World {
    fn owner(&self) -> String {
        self.h.owner.clone()
    }

    /// The owner's signed write `w`, received at `at`; admitted.
    fn owner_write(&self, w: Vec<u8>, at: i64) {
        let owner = self.owner();
        let out = self
            .h
            .relay
            .receive(&owner, from(&owner, w), NodeTime(at))
            .unwrap();
        assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    }

    /// A grant from the owner to `grantee` over `protocol` with `actions`; returns its id.
    fn grant(&self, grantee: &str, protocol: &str, actions: &str, at: i64) -> String {
        let spec = GrantSpec {
            issuer: self.owner(),
            grantee: grantee.to_owned(),
            scope_json: format!(
                r#"{{"protocol":"{protocol}","protocolPath":[],"actions":[{actions}],
                     "validFrom":"2027-01-01T00:00:00Z"}}"#
            ),
            parent: None,
        };
        let (id, w) = signed_grant_write(&self.h.key, &spec, at).unwrap();
        self.owner_write(w, at);
        id
    }

    fn apply(&self, op: &Op, at: i64) -> Reply {
        self.h
            .relay
            .mailbox_apply(&self.h.owner, op, NodeTime(at))
            .unwrap()
    }

    fn claim(&self, who: &str, g: &Grant, h: &str, at: i64) -> Reply {
        self.apply(
            &Op::Claim {
                who: who.into(),
                g: Some(g.clone()),
                h: h.into(),
                dur: 60_000,
                at: 0,
            },
            at,
        )
    }

    fn pull_owner(&self, at: i64) -> Vec<Entry> {
        let op = Op::Pull {
            who: self.owner(),
            g: None,
            cursor: 0,
            f: PullFilter::default(),
            limit: 1000,
            at: 0,
        };
        match self.apply(&op, at) {
            Reply::Entries { es } => es,
            other => panic!("{other:?}"),
        }
    }

    fn sender_create(
        &self,
        proto: (&str, &str),
        path: &[&str],
        parent: Option<&str>,
        at: i64,
    ) -> IngestOutcome {
        let w = create(
            &self.h.sender_key,
            &self.h.sender,
            proto,
            path,
            parent,
            br#"{"q":1}"#,
        );
        self.h
            .relay
            .receive(&self.h.owner, from(&self.h.sender, w), NodeTime(at))
            .unwrap()
    }
}

fn world(dir: &std::path::Path) -> World {
    let h = hosted(dir);
    let q = protocol_hash(&q_doc()).unwrap();
    let agent = |_| peer_did(&CompositeKey::generate().unwrap().public_multikey()).unwrap();
    let (agent_a, agent_b) = (agent(0), agent(1));
    let mut w = World {
        h,
        q,
        agent_a,
        agent_b,
        grant_a: dummy(),
        grant_b: dummy(),
    };
    // Q installed, and a node delegation over Q so the relay may process it
    let install = write(
        &w.h.key,
        &w.owner(),
        (cz_protocol::PROTOCOLS_URI, cz_protocol::PROTOCOLS_HASH),
        cz_protocol::system::PROTOCOL_PATH,
        q_doc().as_bytes(),
        cz_protocol::system::PROTOCOL_MEDIA_TYPE,
    );
    w.owner_write(install, NOW + 200);
    w.grant(NODE, &w.q.clone(), r#""process","read""#, NOW + 210);
    // the two agents: read and process over P
    let p = w.h.p.clone();
    let ga = w.grant(&w.agent_a.clone(), &p, r#""process","read""#, NOW + 220);
    let gb = w.grant(&w.agent_b.clone(), &p, r#""process","read""#, NOW + 230);
    w.grant_a = w.h.relay.mailbox_grant(&w.h.owner, &ga).unwrap().unwrap();
    w.grant_b = w.h.relay.mailbox_grant(&w.h.owner, &gb).unwrap().unwrap();
    w
}

fn dummy() -> Grant {
    serde_json::from_value(serde_json::json!({
        "id": "", "kind": "delegation", "issuer": "", "grantee": "",
        "scope": {"protocol": "", "path": [], "actions": [], "window": {"start": 0, "stop": null},
                  "depth": 0, "history": true, "condition": {"t": "always"}, "filter": {"t": "any"}},
        "parent": null, "proofOk": true
    }))
    .unwrap_or_else(|_| panic!("grant shape"))
}

// @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Competing consumers]]
// @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Agent revoked while holding a lease]]
#[test]
fn e2e_agents_compete_and_revocation_frees_the_lease() {
    let dir = tempfile::tempdir().unwrap();
    let w = world(dir.path());
    let out =
        w.h.relay
            .receive(
                &w.h.owner,
                w.h.sender_message("thread", r#"{"job":1}"#),
                NodeTime(NOW + 10_000),
            )
            .unwrap();
    let IngestOutcome::Admitted { record, .. } = out else {
        panic!("{out:?}")
    };
    let h = record.to_string();
    let (a, b) = (w.agent_a.clone(), w.agent_b.clone());
    // both agents see the job; A claims it, B is refused while A holds it
    for (who, g) in [(&a, &w.grant_a), (&b, &w.grant_b)] {
        let es = match w.apply(
            &Op::Pull {
                who: who.clone(),
                g: Some(g.clone()),
                cursor: 0,
                f: PullFilter::default(),
                limit: 10,
                at: 0,
            },
            NOW + 10_001,
        ) {
            Reply::Entries { es } => es,
            other => panic!("{other:?}"),
        };
        assert!(es.iter().any(|e| e.hash == h), "{who} sees the job");
    }
    let t1 = NOW + 11_000;
    assert_eq!(
        w.claim(&a, &w.grant_a, &h, t1),
        Reply::Leased {
            expires: t(t1 + 60_000)
        }
    );
    assert_eq!(
        w.claim(&b, &w.grant_b, &h, t1 + 1),
        Reply::Error {
            rule: "lease-held".into()
        }
    );
    // the owner revokes A's grant mid-lease: B claims at once, long before A's lease would expire
    let revocation =
        signed_revocation_write(&w.owner(), &w.h.key, &w.grant_a.id, t1 + 1_000).unwrap();
    w.owner_write(revocation, t1 + 1_000);
    assert_eq!(
        w.claim(&b, &w.grant_b, &h, t1 + 2_000),
        Reply::Leased {
            expires: t(t1 + 62_000)
        }
    );
    // A can no longer claim or ack; B acks
    assert_eq!(
        w.claim(&a, &w.grant_a, &h, t1 + 3_000),
        Reply::Error {
            rule: "ack-not-permitted".into()
        }
    );
    assert_eq!(
        w.apply(
            &Op::Ack {
                who: b.clone(),
                g: Some(w.grant_b.clone()),
                target: AckTarget::One { h: h.clone() },
                at: 0
            },
            t1 + 4_000
        ),
        Reply::Acked { n: 1 }
    );
    assert!(
        w.pull_owner(t1 + 5_000)
            .iter()
            .find(|e| e.hash == h)
            .unwrap()
            .acked
    );
}

// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Owner never fetches]]
// @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Agent pulls on the relay]]
#[test]
fn e2e_unfetched_opaque_payload_expires() {
    let dir = tempfile::tempdir().unwrap();
    let w = world(dir.path());
    w.h.relay.system().set_unfetched_ttl(2 * DAY_MS).unwrap();
    let inner = b"sealed to the owner";
    let envelope = [b"outer:".as_slice(), inner].concat();
    let t0 = NOW + 10_000;
    let Held::ReceiptOnly { receipt } =
        w.h.relay
            .hold_for_owner(
                &Arrival {
                    receiver: &w.h.owner,
                    sender: &w.h.sender,
                    envelope: &envelope,
                    at: NodeTime(t0),
                },
                inner,
            )
            .unwrap()
    else {
        panic!("held")
    };
    // no agent ever sees it
    let es = match w.apply(
        &Op::Pull {
            who: w.agent_a.clone(),
            g: Some(w.grant_a.clone()),
            cursor: 0,
            f: PullFilter::default(),
            limit: 10,
            at: 0,
        },
        t0 + 1,
    ) {
        Reply::Entries { es } => es,
        other => panic!("{other:?}"),
    };
    assert!(es.iter().all(|e| e.hash != receipt));
    let data = |r: &str| w.h.relay.tenant(&w.h.owner).unwrap().store().read_data(r);
    w.h.relay.tick_open(NodeTime(t0 + 2 * DAY_MS - 1)).unwrap();
    assert_eq!(data(&receipt).unwrap().as_deref(), Some(inner.as_slice()));
    w.h.relay.tick_open(NodeTime(t0 + 2 * DAY_MS)).unwrap();
    assert!(matches!(data(&receipt), Err(StoreError::ContentErased)));
    let e = w
        .pull_owner(t0 + 2 * DAY_MS + 1)
        .into_iter()
        .find(|e| e.hash == receipt)
        .unwrap();
    assert!(
        e.is_opaque && !e.blob && !e.acked,
        "the entry and receipt stay"
    );
}

// @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#No reply in time]]
// @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Reply after the deadline]]
#[test]
fn e2e_request_times_out_and_late_reply_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let w = world(dir.path());
    let q = (Q_URI, w.q.as_str());
    let t0 = NOW + 10_000;
    let out = w.sender_create(q, &["request"], None, t0);
    let IngestOutcome::Admitted { record: req, .. } = out else {
        panic!("{out:?}")
    };
    let req = req.to_string();
    // nothing before the deadline; one timeout at it, and only one
    assert!(
        w.h.relay
            .tick_open(NodeTime(t0 + HOUR - 1))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        w.h.relay.tick_open(NodeTime(t0 + HOUR)).unwrap(),
        [(w.owner(), 1)]
    );
    assert!(
        w.h.relay
            .tick_open(NodeTime(t0 + HOUR + 1))
            .unwrap()
            .is_empty()
    );
    let es = w.pull_owner(t0 + HOUR + 2);
    let timeouts: Vec<&Entry> = es
        .iter()
        .filter(|e| matches!(e.kind, Kind::TimedOut { .. }))
        .collect();
    assert_eq!(timeouts.len(), 1);
    assert_eq!(
        timeouts[0].kind,
        Kind::TimedOut {
            request: req.clone()
        }
    );
    // the late reply is refused, with a receipt and no entry
    let out = w.sender_create(q, &["request", "answer"], Some(&req), t0 + HOUR + 10);
    let IngestOutcome::Refused { stage, rule, .. } = out else {
        panic!("{out:?}")
    };
    assert_eq!(
        (stage, rule.as_str()),
        (Stage::Admission, "reply-after-timeout")
    );
    assert_eq!(
        w.pull_owner(t0 + HOUR + 11).len(),
        es.len(),
        "no entry for the late reply"
    );
}
