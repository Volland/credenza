//! Generators of the mailbox kind (m2-mailbox design "Capability model" Oracle): three senders and
//! two agents with grants with and without `process`, `history` both ways and chains of depth 1 to
//! 3; revocations at generated node times, of leaves and of chain links; both hosts and both
//! custodies; transaction numbers that skip (and now and then regress) and node times that never
//! decrease; deadlines, lease expiries and `addedAt + unfetchedTtl` near the operation times; empty
//! and generated filters. [`replayed`] delivers every arrival twice.

use crate::generate::OWNER;
use cz_model::mailbox::{AckTarget, Arrival, MailBox, Op, PullFilter, Retention};
use cz_model::{
    Action, CaseBody, Cond, Custody, Filter, Grant, GrantKind, Host, Outcome, Record, Scope, Stage,
    State, Time, Vid, Window, Witness,
};
use proptest::prelude::*;
use proptest::strategy::BoxedStrategy;

pub const BOB: &str = "did:web:bob.example";
pub const CAROL: &str = "did:web:carol.example";
pub const STRANGER: &str = "did:web:stranger.example";
pub const AGENT_A: &str = "did:key:agentA";
pub const AGENT_B: &str = "did:key:agentB";
pub const HUB: &str = "did:key:hub";
pub const CHAT: &str = "https://example.org/chat";
pub const OTHER: &str = "https://example.org/other";

const SENDERS: [&str; 3] = [BOB, CAROL, STRANGER];
/// The hashes of the seed arrivals; `h0` is the contended entry.
const SEEDS: [&str; 3] = ["h0", "h1", "h2"];

fn s(v: &str) -> Vid {
    v.to_string()
}

fn scope(actions: Vec<Action>, start: Time, depth: u64, history: bool) -> Scope {
    Scope {
        protocol: s(CHAT),
        path: vec![s("message")],
        actions,
        window: Window { start, stop: None },
        depth,
        history,
        condition: Cond::Always,
        filter: Filter::Any,
    }
}

fn grant(id: &str, issuer: &str, grantee: &str, sc: Scope, parent: Option<&str>) -> Grant {
    Grant {
        id: s(id),
        kind: GrantKind::Delegation,
        issuer: s(issuer),
        grantee: s(grantee),
        scope: sc,
        parent: parent.map(s),
        proof_ok: true,
    }
}

/// The grants: A and B may read and process; `aRead` only reads; `aLate` reads from 400 without
/// history; `aDeep` is A's grant at the end of the chain owner → hub → A (depth 2), and `aDeep3`
/// one link longer.
pub fn grants() -> Vec<Grant> {
    let rp = || vec![Action::Read, Action::Process];
    vec![
        grant("gA", OWNER, AGENT_A, scope(rp(), 0, 0, true), None),
        grant("gB", OWNER, AGENT_B, scope(rp(), 0, 0, true), None),
        grant(
            "aRead",
            OWNER,
            AGENT_A,
            scope(vec![Action::Read], 0, 0, true),
            None,
        ),
        grant(
            "aLate",
            OWNER,
            AGENT_A,
            scope(vec![Action::Read], 400, 0, false),
            None,
        ),
        grant("hub", OWNER, HUB, scope(rp(), 0, 3, true), None),
        grant("aDeep", HUB, AGENT_A, scope(rp(), 0, 2, true), Some("hub")),
        grant("hub2", HUB, AGENT_B, scope(rp(), 0, 2, true), Some("hub")),
        grant(
            "aDeep3",
            AGENT_B,
            AGENT_A,
            scope(rp(), 0, 1, true),
            Some("hub2"),
        ),
    ]
}

/// Who acts, with the grant they present.
fn actor() -> BoxedStrategy<(Vid, Option<Grant>)> {
    let gs = grants();
    let pick = move |id: &str| gs.iter().find(|g| g.id == id).cloned();
    prop_oneof![
        3 => Just((s(OWNER), None)),
        3 => Just((s(AGENT_A), pick("gA"))),
        2 => Just((s(AGENT_B), pick("gB"))),
        1 => Just((s(AGENT_A), pick("aRead"))),
        1 => Just((s(AGENT_A), pick("aLate"))),
        1 => Just((s(AGENT_A), pick("aDeep"))),
        1 => Just((s(AGENT_A), pick("aDeep3"))),
        1 => Just((s(AGENT_B), None)),
    ]
    .boxed()
}

/// Biased towards the first hashes, so claims and acks contend for the same entries.
fn hash() -> BoxedStrategy<String> {
    prop_oneof![
        4 => Just(s("h0")),
        3 => Just(s("h1")),
        2 => Just(s("h2")),
        2 => prop::sample::select(vec!["h3", "h4", "h5"]).prop_map(s),
    ]
    .boxed()
}

fn protocol() -> BoxedStrategy<String> {
    prop_oneof![3 => Just(s(CHAT)), 1 => Just(s(OTHER))].boxed()
}

fn retention() -> BoxedStrategy<Retention> {
    prop_oneof![
        2 => Just(Retention::Forever),
        2 => Just(Retention::UntilAck),
        1 => (0u64..60).prop_map(|d| Retention::Ttl { expires_at: d }),
    ]
    .boxed()
}

fn filter() -> BoxedStrategy<PullFilter> {
    (
        prop::option::weighted(0.3, protocol()),
        prop::option::weighted(0.3, prop::sample::select(SENDERS.to_vec()).prop_map(s)),
    )
        .prop_map(|(protocol, sender)| PullFilter { protocol, sender })
        .boxed()
}

/// One operation before its transaction number and node time are fixed: `(op, tx gap, time gap)`.
#[derive(Debug, Clone)]
enum Spec {
    Arrive {
        h: String,
        from: Vid,
        protocol: String,
        retention: Retention,
        custody: Custody,
        deadline: Option<Time>,
        reply_to: Option<String>,
        outcome: Outcome,
    },
    Pull(Vid, Option<Grant>, u64, PullFilter, u64),
    Ack(Vid, Option<Grant>, AckTarget),
    Claim(Vid, Option<Grant>, String, Time),
    Release(Vid, String),
    Tick,
}

fn outcome() -> BoxedStrategy<Outcome> {
    prop_oneof![
        6 => Just(Outcome::Projected { w: Witness::Owner }),
        2 => Just(Outcome::ReceiptOnly),
        1 => Just(Outcome::Refused { stage: Stage::Envelope, rule: s("relationship-required") }),
    ]
    .boxed()
}

fn spec() -> BoxedStrategy<Spec> {
    let arrive = (
        hash(),
        prop::sample::select(SENDERS.to_vec()).prop_map(s),
        protocol(),
        retention(),
        prop_oneof![Just(Custody::Node), Just(Custody::Owner)],
        prop::option::weighted(0.3, 0u64..80),
        prop::option::weighted(0.25, prop_oneof![hash(), Just(s("nothing"))]),
        outcome(),
    )
        .prop_map(
            |(h, from, protocol, retention, custody, deadline, reply_to, outcome)| Spec::Arrive {
                h,
                from,
                protocol,
                retention,
                custody,
                deadline,
                reply_to,
                outcome,
            },
        );
    let pull = (actor(), 0u64..8, filter(), 1u64..6)
        .prop_map(|((who, g), c, f, n)| Spec::Pull(who, g, c, f, n));
    let target = prop_oneof![
        3 => hash().prop_map(|h| AckTarget::One { h }),
        1 => Just(AckTarget::One { h: s("nope") }),
        2 => (0u64..10).prop_map(|seq| AckTarget::UpTo { seq }),
    ];
    let ack = (actor(), target).prop_map(|((who, g), x)| Spec::Ack(who, g, x));
    let claim = (
        actor(),
        prop_oneof![5 => hash(), 1 => Just(s("nope"))],
        prop_oneof![1 => Just(0u64), 2 => 1u64..40, 3 => 40u64..400, 1 => Just(1_000_000u64)],
    )
        .prop_map(|((who, g), h, d)| Spec::Claim(who, g, h, d));
    let release = (actor(), hash()).prop_map(|((who, _), h)| Spec::Release(who, h));
    prop_oneof![
        5 => arrive,
        3 => pull,
        3 => ack,
        3 => claim,
        1 => release,
        2 => Just(Spec::Tick),
    ]
    .boxed()
}

fn record(protocol: &str, author: &str, parent: Option<String>) -> Record {
    Record {
        id: s("r"),
        protocol: s(protocol),
        path: vec![s("message")],
        author: s(author),
        recipient: None,
        parent,
        added_at: 0,
    }
}

fn op_of(spec: Spec, tx: u64, t: Time) -> Op {
    match spec {
        Spec::Arrive {
            h,
            from,
            protocol,
            retention,
            custody,
            deadline,
            reply_to,
            outcome,
        } => Op::Arrive {
            tx,
            at: t,
            a: Arrival {
                hash: h,
                record: record(&protocol, &from, reply_to.clone()),
                sender: from,
                custody,
                retention: match retention {
                    Retention::Ttl { expires_at } => Retention::Ttl {
                        expires_at: t.saturating_add(expires_at),
                    },
                    r => r,
                },
                deadline: deadline.map(|d| t.saturating_add(d)),
                reply_to,
                outcome,
            },
        },
        Spec::Pull(who, g, cursor, f, limit) => Op::Pull {
            who,
            g,
            cursor,
            f,
            limit,
            at: t,
        },
        Spec::Ack(who, g, target) => Op::Ack {
            who,
            g,
            target,
            at: t,
        },
        Spec::Claim(who, g, h, dur) => Op::Claim {
            who,
            g,
            h,
            dur,
            at: t,
        },
        Spec::Release(who, h) => Op::Release { who, h, at: t },
        Spec::Tick => Op::Tick { tx, at: t },
    }
}

/// The state: the grants, with up to two revocations at generated node times.
fn state() -> BoxedStrategy<State> {
    let ids = ["gA", "gB", "hub", "aDeep", "hub2"];
    prop::collection::vec((prop::sample::select(ids.to_vec()), 1u64..100), 0..=2)
        .prop_map(|rs| State {
            owner: s(OWNER),
            protocols: vec![],
            grants: grants(),
            revoked: rs.into_iter().map(|(g, t)| (s(g), t)).collect(),
            records: vec![],
            relationships: vec![],
            facts: vec![],
            max_depth: 3,
        })
        .boxed()
}

/// A plain message from Bob on the chat protocol: the entries a trace starts with, so that later
/// claims and acks find something to contend for; with a deadline, a request.
fn seed_arrival(h: &str, custody: Custody, deadline: Option<Time>) -> Spec {
    Spec::Arrive {
        h: s(h),
        from: s(BOB),
        protocol: s(CHAT),
        retention: Retention::UntilAck,
        custody,
        deadline,
        reply_to: None,
        outcome: Outcome::Projected { w: Witness::Owner },
    }
}

/// Contention on `h0`: agent A (under `gA`, or `aDeep` at the end of a chain) claims it right after
/// the seeds, and the owner or agent B claims it as the last operation, after most revocation times,
/// so that leases are held, contended and ended by revocation.
fn contention(deep: bool, by_owner: bool) -> (Spec, Spec) {
    let gs = grants();
    let pick = |id: &str| gs.iter().find(|g| g.id == id).cloned();
    let first = Spec::Claim(
        s(AGENT_A),
        pick(if deep { "aDeep" } else { "gA" }),
        s("h0"),
        400,
    );
    let last = if by_owner {
        Spec::Claim(s(OWNER), None, s("h0"), 50)
    } else {
        Spec::Claim(s(AGENT_B), pick("gB"), s("h0"), 50)
    };
    (first, last)
}

/// One operation with its transaction-number gap, node-time gap and whether its transaction number
/// regresses.
type Step = (Spec, u64, u64, bool);

/// `mailbox-trace` cases: one to three seed arrivals, an optional [`contention`] pair around up to
/// twelve generated operations; transaction numbers mostly increasing with gaps, node times never
/// decreasing.
pub fn trace_body() -> BoxedStrategy<CaseBody> {
    let seeds = prop::collection::vec(
        (
            prop_oneof![3 => Just(Custody::Node), 1 => Just(Custody::Owner)],
            prop::option::weighted(0.5, 1u64..60),
        ),
        1..=3,
    );
    (
        state(),
        prop_oneof![Just(Host::Core), Just(Host::Relay)],
        prop_oneof![3 => Just(300_000u64), 1 => Just(20u64)],
        30u64..200,
        seeds,
        prop::collection::vec(
            (spec(), 0u64..4, 0u64..30, prop::bool::weighted(0.05)),
            1..=12,
        ),
        prop::option::weighted(0.3, (prop::bool::ANY, prop::bool::ANY)),
    )
        .prop_map(
            |(state, host, max_lease, unfetched_ttl, seeds, specs, contend)| {
                let mut steps: Vec<Step> = seeds
                    .into_iter()
                    .zip(SEEDS)
                    .map(|((c, d), h)| (seed_arrival(h, c, d), 0, 0, false))
                    .collect();
                let last = contend.map(|(deep, by_owner)| {
                    let (first, last) = contention(deep, by_owner);
                    steps.push((first, 0, 1, false));
                    (last, 0, 60, false)
                });
                steps.extend(specs);
                steps.extend(last);
                let mut tx = 0u64;
                let mut t = 0u64;
                let mut ops = Vec::new();
                for (sp, tx_gap, t_gap, regress) in steps {
                    t = t.saturating_add(t_gap);
                    tx = if regress {
                        tx.saturating_sub(1)
                    } else {
                        tx.saturating_add(1).saturating_add(tx_gap)
                    };
                    ops.push(op_of(sp, tx, t));
                }
                CaseBody::MailboxTrace {
                    state,
                    mbox: MailBox {
                        owner: s(OWNER),
                        host,
                        last: 0,
                        last_at: 0,
                        max_lease,
                        unfetched_ttl,
                        entries: vec![],
                        leases: vec![],
                        refused: vec![],
                    },
                    ops,
                }
            },
        )
        .boxed()
}

/// [`trace_body`]'s trace with every arrival delivered twice, as a retransmitting sender would.
pub fn replayed(b: CaseBody) -> CaseBody {
    match b {
        CaseBody::MailboxTrace { state, mbox, ops } => CaseBody::MailboxTrace {
            state,
            mbox,
            ops: ops
                .into_iter()
                .flat_map(|op| match &op {
                    Op::Arrive { .. } => vec![op.clone(), op],
                    _ => vec![op],
                })
                .collect(),
        },
        other => other,
    }
}
