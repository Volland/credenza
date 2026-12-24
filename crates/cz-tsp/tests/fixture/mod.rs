//! Shared fixtures of the TSP suite: the ingest suite's owner store, parties and signers
//! (`crates/cz-ingest/tests/common`), TSP VIDs for them, the owner's relay (node VID
//! `did:web:relay.example.org`) and a resolver publishing their keys and the owner's route.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../cz-ingest/tests/common/mod.rs"]
pub mod common;

use std::cell::RefCell;

use common::{Env, P1, Party as Author, T0, anyone, open_builder, open_rules};
use cz_ingest::StaticInputs;
use cz_model::{Action, Custody, Host, Time};
use cz_store::NodeTime;
use cz_tsp::admit::{Admission, Admitted, Inputs};
use cz_tsp::chunk::{Assembler, AssemblyWindow};
use cz_tsp::envelope::Limits;
use cz_tsp::receive::{EnvelopeContext, NoContext, Node, Opened, Received};
use cz_tsp::stage_one::{NoPolicy, StageOne};
use cz_tsp::{Party, Refusal, StaticResolver};
use serde_json::Value;
use url::Url;

/// The owner's relay.
pub const NODE: &str = "did:web:relay.example.org";

pub fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// A post-quantum TSP VID named `vid`.
pub fn tsp(vid: &str) -> Party {
    Party::generate(vid, url("tcp://127.0.0.1:4000"))
}

/// The node time of the suite's `T0`, as the envelope layer counts it.
pub fn t0() -> Time {
    u64::try_from(T0.0).unwrap()
}

pub fn time(t: NodeTime) -> Time {
    u64::try_from(t.0).unwrap()
}

/// The owner's store and relay: the owner VID (the store's owner DID) and the node VID, both
/// published, the owner with route `[NODE]`; P1 types `thread` (node custody) and `diary` (owner
/// custody).
pub struct World {
    pub env: Env,
    pub resolver: StaticResolver,
    pub node: Party,
    pub owner: Party,
    pub hosted: Vec<String>,
    pub forwards: Vec<String>,
    pub limits: Limits,
    pub assembler: RefCell<Assembler>,
}

impl World {
    pub fn new() -> World {
        let env = Env::new();
        let resolver = StaticResolver::new();
        let node = tsp(NODE);
        let owner = tsp(&env.owner.did);
        resolver.publish(node.public(), vec![]);
        resolver.publish(owner.public(), vec![NODE.to_string()]);
        let hosted = vec![owner.vid().to_string()];
        World {
            env,
            resolver,
            node,
            owner,
            hosted,
            forwards: vec![],
            limits: Limits::default(),
            assembler: RefCell::new(Assembler::new(
                Limits::default().inline,
                AssemblyWindow::default(),
            )),
        }
    }

    /// A TSP VID for an author (sender = author), published, its DID imported.
    pub fn sender(&self, a: &Author) -> Party {
        let p = tsp(&a.did);
        self.resolver.publish(p.public(), vec![]);
        self.env.import_peer(&a.did);
        p
    }

    pub fn node_at<'a>(&'a self, context: &'a dyn EnvelopeContext) -> Node<'a> {
        Node {
            party: &self.node,
            hosted: &self.hosted,
            forwards: &self.forwards,
            resolver: &self.resolver,
            context,
            limits: self.limits,
        }
    }

    /// The relay receives `bytes` at `T0` under no envelope policy.
    pub fn relay(&self, bytes: &[u8]) -> Result<Received, Refusal> {
        self.relay_with(bytes, t0(), &NoPolicy)
    }

    pub fn relay_with(
        &self,
        bytes: &[u8],
        at: Time,
        policy: &dyn StageOne,
    ) -> Result<Received, Refusal> {
        self.node_at(&NoContext).receive(bytes, at, policy)
    }

    pub fn admit(&self, opened: &Opened, inputs: &StaticInputs, now: NodeTime) -> Admitted {
        Admission {
            store: &self.env.store,
            inputs: Inputs::Fixed(inputs),
        }
        .admit(opened, &mut self.assembler.borrow_mut(), now)
        .unwrap()
    }
}

/// The owner core's inputs: the open P1 types plus `diary` with owner custody.
pub fn core_inputs() -> StaticInputs {
    inputs(Host::Core)
}

/// The relay's inputs (host `Relay`).
pub fn relay_inputs() -> StaticInputs {
    inputs(Host::Relay)
}

fn inputs(host: Host) -> StaticInputs {
    open_builder()
        .type_(
            P1,
            &["diary"],
            anyone(&[Action::Create]),
            open_rules().custody(Custody::Owner),
        )
        .type_(
            P1,
            &["big"],
            anyone(&[Action::Create]),
            open_rules().max_size(8 << 20),
        )
        .host(host)
        .build()
        .unwrap()
}

/// The payload of `m` signed by `a`, with optional inline data.
pub fn payload(a: &Author, m: &Value, data: Option<&[u8]>) -> Vec<u8> {
    common::signed(a, m, data).payload
}

pub fn opened(r: Received) -> Opened {
    match r {
        Received::Open(o) => o,
        other => panic!("expected an opened message, got {other:?}"),
    }
}

pub fn ingested(a: Admitted) -> cz_ingest::IngestOutcome {
    match a {
        Admitted::Ingested(o) => o,
        other => panic!("expected ingest to decide, got {other:?}"),
    }
}

pub fn refused(a: &Admitted) -> String {
    match a {
        Admitted::Refused { rule, .. } => rule.clone(),
        Admitted::Ingested(cz_ingest::IngestOutcome::Refused { rule, .. }) => rule.clone(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
