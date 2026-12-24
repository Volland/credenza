//! m2-tsp-identity task 4.2: the `decide` and `route` corpus through real TSP envelopes, then
//! through both implementations.
//!
//! Each case's message is authored, signed with a composite author key and sealed by its
//! `sealedTo` (node custody directly to the relay, owner custody nested through it). The relay
//! receives it, and the owner opens held messages. The model message is then rebuilt from what
//! the TSP layer gives:
//! - `sender` and `sealedTo` from the envelope;
//! - `authorSigOk` from verifying the author signature;
//! - the other fields from the decoded payload.
//!
//! It must equal the case's message, and the rebuilt case must agree between `cz-authz` and the
//! Lean model. Needs the Lean runner, hence `lean_oracle` in the names.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use chacha20::ChaCha20Rng;
use cz_crypto::composite::CompositeSigningKey;
use cz_model::wire::{MessageBody, ProtocolRef, decode_payload, encode_payload};
use cz_model::{Case, CaseBody, Message};
use cz_oracle::corpus::load_lines;
use cz_oracle::oracle_dir;
use cz_oracle::runner::case_line;
use cz_tsp::envelope::Limits;
use cz_tsp::receive::{NoContext, Node, Received, open_held};
use cz_tsp::seal::seal_for;
use cz_tsp::stage_one::NoPolicy;
use cz_tsp::{Party, StaticResolver, author};
use rand_core::SeedableRng;
use std::collections::BTreeMap;
use url::Url;

const NODE: &str = "did:web:relay.example.org";

fn endpoint() -> Url {
    Url::parse("tcp://127.0.0.1:4000").unwrap()
}

fn message_of(b: &CaseBody) -> Option<&Message> {
    match b {
        CaseBody::Decide { message, .. } | CaseBody::Route { message, .. } => Some(message),
        _ => None,
    }
}

fn message_mut(b: &mut CaseBody) -> Option<&mut Message> {
    match b {
        CaseBody::Decide { message, .. } | CaseBody::Route { message, .. } => Some(message),
        _ => None,
    }
}

fn owner_of(b: &CaseBody) -> String {
    match b {
        CaseBody::Decide { state, .. } | CaseBody::Route { state, .. } => state.owner.clone(),
        _ => unreachable!(),
    }
}

/// The parties and author keys of one run, made once per VID.
struct Parties {
    resolver: StaticResolver,
    parties: BTreeMap<String, Party>,
    authors: BTreeMap<String, CompositeSigningKey>,
    rng: ChaCha20Rng,
}

impl Parties {
    fn party(&mut self, vid: &str) -> Party {
        if let Some(p) = self.parties.get(vid) {
            return p.clone();
        }
        let p = Party::generate(vid, endpoint());
        self.resolver.publish(p.public(), vec![]);
        self.parties.insert(vid.to_string(), p.clone());
        p
    }

    fn author(&mut self, vid: &str) -> &CompositeSigningKey {
        let rng = &mut self.rng;
        self.authors
            .entry(vid.to_string())
            .or_insert_with(|| CompositeSigningKey::generate(rng))
    }
}

/// The wire message of a model message.
fn body(m: &Message) -> MessageBody {
    let op = serde_json::to_value(m.action).unwrap();
    MessageBody {
        op: op.as_str().unwrap().to_string(),
        author: m.author.clone(),
        recipient: m.recipient.clone(),
        protocol: ProtocolRef {
            uri: "https://example.org/p".into(),
            hash: m.protocol.clone(),
        },
        path: m.path.clone(),
        parent: m.parent.clone(),
        grant: m.grant.clone(),
        data_cid: None,
        data_format: None,
        date_created: "2027-01-01T00:00:00Z".into(),
    }
}

/// `m` sent through TSP and rebuilt from what the TSP layer gives.
fn through_tsp(ps: &mut Parties, owner_vid: &str, m: &Message) -> Message {
    let owner = ps.party(owner_vid);
    let node = ps.party(NODE);
    let sender = ps.party(&m.sender);
    let wire = body(m);
    // authorSigOk = false: signed by a key that is not the author's.
    let signer = if m.author_sig_ok {
        m.author.clone()
    } else {
        format!("{}#impostor", m.author)
    };
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let sig = author::sign(ps.author(&signer), &wire, &mut rng).unwrap();
    let payload = encode_payload(&wire, &sig, None).unwrap();
    let sealed = seal_for(
        m.sealed_to,
        &sender,
        &owner.public(),
        &node.public(),
        &payload,
    )
    .unwrap();
    let hosted = vec![owner_vid.to_string()];
    let relay = Node {
        party: &node,
        hosted: &hosted,
        forwards: &[],
        resolver: &ps.resolver,
        context: &NoContext,
        limits: Limits::default(),
    };
    let opened = match relay.receive(&sealed.bytes, m.at, &NoPolicy).unwrap() {
        Received::Open(o) => o,
        Received::Held(h) => open_held(
            &owner,
            &h.inner,
            &ps.resolver,
            &NoContext,
            &Limits::default(),
            m.at,
        )
        .unwrap(),
        other => panic!("unexpected {other:?}"),
    };
    let p = decode_payload(&opened.payload).unwrap();
    let author_key = ps.author(&p.message.author).public_key();
    let author_sig_ok = author::verify(&author_key, &p).unwrap_or(false);
    let action = serde_json::from_value(serde_json::Value::String(p.message.op.clone())).unwrap();
    Message {
        author: p.message.author,
        sender: opened.sender.clone(),
        sealed_to: opened.sealed_to(),
        protocol: p.message.protocol.hash,
        path: p.message.path,
        action,
        recipient: p.message.recipient,
        parent: p.message.parent,
        grant: p.message.grant,
        at: m.at,
        author_sig_ok,
    }
}

// @tg: [[openspec:differential-oracle#Generated coverage]]
#[test]
fn corpus_through_tsp_agrees_lean_oracle() {
    let lines =
        load_lines(&[oracle_dir().join("cases").join("authorization-model.jsonl")]).unwrap();
    let mut ps = Parties {
        resolver: StaticResolver::new(),
        parties: BTreeMap::new(),
        authors: BTreeMap::new(),
        rng: ChaCha20Rng::from_seed([1; 32]),
    };
    let (mut rebuilt, mut custodies) = (Vec::new(), BTreeMap::<String, usize>::new());
    for line in &lines {
        let case: Case = serde_json::from_str(line).unwrap();
        let mut body = case.body.clone();
        let Some(m) = message_of(&body).cloned() else {
            continue;
        };
        let back = through_tsp(&mut ps, &owner_of(&body), &m);
        assert_eq!(back, m, "{}: the TSP layer changed the message", case.id);
        *custodies
            .entry(format!("{:?}/{}", back.sealed_to, back.author_sig_ok))
            .or_default() += 1;
        *message_mut(&mut body).unwrap() = back;
        rebuilt.push(case_line(&format!("tsp/{}", case.id), &body).unwrap());
    }
    // Both custodies, and both author-signature outcomes, came through the envelopes.
    for k in ["Node/true", "Owner/true"] {
        assert!(custodies.contains_key(k), "no {k} case in {custodies:?}");
    }
    assert!(
        custodies.keys().any(|k| k.ends_with("/false")),
        "no authorSigOk=false case in {custodies:?}"
    );
    let report = common::oracle().run_lines(&rebuilt).unwrap();
    eprintln!("{}", report.summary());
    assert!(report.ok(), "{}", report.summary());
    assert_eq!(report.cases, rebuilt.len());
}
