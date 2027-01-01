//! Case generators (design D5): at most 4 VIDs, 3 protocols, 8 type rules, 6 grants of both kinds,
//! chain depth 4, 6 policy rules and record trees of depth 3; node times in `0..100` biased to
//! window edges; both `sealedTo` values. Generation is deterministic in `(seed, index)`, so a
//! failing case can be generated again and shrunk.

use cz_model::{
    AcceptCase, Action, ActionRule, CaseBody, Check, CompositeCheck, Cond, Custody, Filter, Grant,
    GrantKind, Host, Message, Policy, PqClass, Proof, Protocol, Record, Rule, Scope, Stage, State,
    Strength, Subject, TypeRule, Who, Window,
};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::strategy::{BoxedStrategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

pub const OWNER: &str = "did:o";
pub const VIDS: [&str; 4] = [OWNER, "did:a", "did:b", "did:c"];
const OTHERS: [&str; 3] = ["did:a", "did:b", "did:c"];
pub const PROTOCOLS: [&str; 3] = ["P0", "P1", "P2"];

fn st(x: &str) -> String {
    x.to_string()
}

fn pth(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|x| st(x)).collect()
}

/// Every declared path; records form the tree `a` / `a/b` / `a/b/c`, plus `d`.
pub fn all_paths() -> Vec<Vec<String>> {
    vec![
        pth(&["a"]),
        pth(&["a", "b"]),
        pth(&["a", "b", "c"]),
        pth(&["d"]),
    ]
}

fn prefixes() -> Vec<Vec<String>> {
    vec![pth(&["a"]), pth(&["a", "b"]), pth(&["d"]), vec![]]
}

fn vid() -> BoxedStrategy<String> {
    prop::sample::select(VIDS.to_vec()).prop_map(st).boxed()
}

fn other() -> BoxedStrategy<String> {
    prop::sample::select(OTHERS.to_vec()).prop_map(st).boxed()
}

fn proto() -> BoxedStrategy<String> {
    prop_oneof![6 => Just(st("P0")), 3 => Just(st("P1")), 1 => Just(st("P2"))].boxed()
}

fn path() -> BoxedStrategy<Vec<String>> {
    prop::sample::select(all_paths()).boxed()
}

fn action() -> BoxedStrategy<Action> {
    prop_oneof![
        3 => Just(Action::Create),
        3 => Just(Action::Read),
        2 => Just(Action::Process),
        1 => Just(Action::Update),
        1 => Just(Action::Delete),
        1 => Just(Action::Query),
        1 => Just(Action::Subscribe),
    ]
    .boxed()
}

fn dedup(v: Vec<Action>) -> Vec<Action> {
    let mut out = Vec::new();
    for a in v {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

fn actions() -> BoxedStrategy<Vec<Action>> {
    prop::collection::vec(action(), 1..4)
        .prop_map(dedup)
        .boxed()
}

fn window() -> BoxedStrategy<Window> {
    (0u64..50, prop::option::weighted(0.6, 1u64..60))
        .prop_map(|(start, d)| Window {
            start,
            stop: d.map(|d| start + d),
        })
        .boxed()
}

fn subject() -> BoxedStrategy<Subject> {
    prop_oneof![Just(Subject::Sender), Just(Subject::Author)].boxed()
}

fn pred() -> BoxedStrategy<String> {
    prop::sample::select(vec!["kyc", "ban"])
        .prop_map(st)
        .boxed()
}

pub fn cond() -> BoxedStrategy<Cond> {
    let leaf = prop_oneof![
        4 => Just(Cond::Always),
        1 => prop::collection::vec(vid(), 0..3).prop_map(|vs| Cond::SenderIn { vs }),
        1 => proto().prop_map(|h| Cond::ProtocolIs { h }),
        1 => action().prop_map(|a| Cond::ActionIs { a }),
        2 => (pred(), subject()).prop_map(|(pred, who)| Cond::Fact { pred, who }),
    ];
    leaf.prop_recursive(2, 6, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|c| Cond::Not { c: Box::new(c) }),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| Cond::And {
                a: Box::new(a),
                b: Box::new(b)
            }),
            (inner.clone(), inner).prop_map(|(a, b)| Cond::Or {
                a: Box::new(a),
                b: Box::new(b)
            }),
        ]
    })
    .boxed()
}

pub fn filter() -> BoxedStrategy<Filter> {
    let leaf = prop_oneof![
        4 => Just(Filter::Any),
        1 => prop::collection::vec(vid(), 0..3).prop_map(|vs| Filter::AuthorIn { vs }),
        1 => prop::collection::vec(vid(), 0..3).prop_map(|vs| Filter::RecipientIn { vs }),
        1 => prop::sample::select(prefixes()).prop_map(|p| Filter::PathUnder { p }),
    ];
    leaf.prop_recursive(2, 6, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|f| Filter::Not { f: Box::new(f) }),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| Filter::And {
                a: Box::new(a),
                b: Box::new(b)
            }),
            (inner.clone(), inner).prop_map(|(a, b)| Filter::Or {
                a: Box::new(a),
                b: Box::new(b)
            }),
        ]
    })
    .boxed()
}

fn who() -> BoxedStrategy<Who> {
    let anc = || prop::sample::select(vec![pth(&["a"]), pth(&["a", "b"])]);
    prop_oneof![
        3 => Just(Who::Anyone),
        1 => anc().prop_map(|anc| Who::Author { anc }),
        1 => anc().prop_map(|anc| Who::Recipient { anc }),
        1 => path().prop_map(|path| Who::Role { path }),
    ]
    .boxed()
}

fn type_rule(p: Vec<String>) -> BoxedStrategy<TypeRule> {
    (
        prop::bool::weighted(0.2),
        prop::collection::vec(
            (who(), actions()).prop_map(|(who, can)| ActionRule { who, can }),
            0..3,
        ),
    )
        .prop_map(move |(owner, actions)| TypeRule {
            path: p.clone(),
            custody: if owner { Custody::Owner } else { Custody::Node },
            actions,
        })
        .boxed()
}

fn type_rules(min: usize, max: usize) -> BoxedStrategy<Vec<TypeRule>> {
    prop::sample::subsequence(all_paths(), min..=max)
        .prop_flat_map(|ps| ps.into_iter().map(type_rule).collect::<Vec<_>>())
        .boxed()
}

/// How a child grant is derived from its parent; most links attenuate correctly.
#[derive(Debug, Clone)]
struct LinkSpec {
    grantee: String,
    keep_mask: u8,
    extend_path: bool,
    start_add: u64,
    stop_sub: u64,
    depth_dec: u64,
    keep_history: bool,
    extra_cond: Option<Cond>,
    extra_filter: Option<Filter>,
    widen: Option<u8>,
    wrong_issuer: Option<String>,
    drop_conjuncts: bool,
    relay_kind: bool,
    proof_ok: bool,
}

fn link_spec() -> BoxedStrategy<LinkSpec> {
    (
        (
            other(),
            any::<u8>(),
            any::<bool>(),
            0u64..8,
            0u64..8,
            1u64..=2,
            prop::bool::weighted(0.7),
        ),
        (
            prop::option::weighted(0.2, cond()),
            prop::option::weighted(0.2, filter()),
            prop::option::weighted(0.12, 0u8..6),
            prop::option::weighted(0.06, vid()),
            prop::bool::weighted(0.06),
            prop::bool::weighted(0.03),
            prop::bool::weighted(0.95),
        ),
    )
        .prop_map(
            |(
                (grantee, keep_mask, extend_path, start_add, stop_sub, depth_dec, keep_history),
                (
                    extra_cond,
                    extra_filter,
                    widen,
                    wrong_issuer,
                    drop_conjuncts,
                    relay_kind,
                    proof_ok,
                ),
            )| LinkSpec {
                grantee,
                keep_mask,
                extend_path,
                start_add,
                stop_sub,
                depth_dec,
                keep_history,
                extra_cond,
                extra_filter,
                widen,
                wrong_issuer,
                drop_conjuncts,
                relay_kind,
                proof_ok,
            },
        )
        .boxed()
}

#[derive(Debug, Clone)]
pub(crate) struct ChainSpec {
    root_grantee: String,
    root_scope: Scope,
    root_proof_ok: bool,
    root_by_owner: bool,
    links: Vec<LinkSpec>,
    cycle: bool,
}

pub(crate) fn root_scope() -> BoxedStrategy<Scope> {
    (
        proto(),
        prop::sample::select(prefixes()),
        actions(),
        window(),
        1u64..=4,
        any::<bool>(),
        prop_oneof![3 => Just(Cond::Always), 1 => cond()],
        prop_oneof![3 => Just(Filter::Any), 1 => filter()],
    )
        .prop_map(
            |(protocol, path, actions, window, depth, history, condition, filter)| Scope {
                protocol,
                path,
                actions,
                window,
                depth,
                history,
                condition,
                filter,
            },
        )
        .boxed()
}

pub(crate) fn chain_spec() -> BoxedStrategy<ChainSpec> {
    (
        other(),
        root_scope(),
        prop::bool::weighted(0.95),
        prop::bool::weighted(0.95),
        prop::collection::vec(link_spec(), 0..=3),
        prop::bool::weighted(0.04),
    )
        .prop_map(
            |(root_grantee, root_scope, root_proof_ok, root_by_owner, links, cycle)| ChainSpec {
                root_grantee,
                root_scope,
                root_proof_ok,
                root_by_owner,
                links,
                cycle,
            },
        )
        .boxed()
}

/// The next path segment under `p` in the record tree, if any.
fn extend(p: &[String]) -> Option<Vec<String>> {
    all_paths()
        .into_iter()
        .find(|q| q.len() == p.len() + 1 && q.starts_with(p))
}

/// A child scope derived from `parent` as `l` says.
fn narrow(parent: &Scope, l: &LinkSpec) -> Scope {
    let mut actions: Vec<Action> = parent
        .actions
        .iter()
        .enumerate()
        .filter(|(i, _)| l.keep_mask & (1u8 << (i % 8)) != 0)
        .map(|(_, a)| *a)
        .collect();
    if actions.is_empty() {
        actions.extend(parent.actions.first().copied());
    }
    let path = if l.extend_path {
        extend(&parent.path).unwrap_or_else(|| parent.path.clone())
    } else {
        parent.path.clone()
    };
    let mut start = parent.window.start + l.start_add;
    if let Some(s) = parent.window.stop {
        start = start.min(s);
    }
    let stop = parent
        .window
        .stop
        .map(|s| s.saturating_sub(l.stop_sub).max(start));
    let inherit_c = if l.drop_conjuncts {
        Cond::Always
    } else {
        parent.condition.clone()
    };
    let inherit_f = if l.drop_conjuncts {
        Filter::Any
    } else {
        parent.filter.clone()
    };
    let mut sc = Scope {
        protocol: parent.protocol.clone(),
        path,
        actions,
        window: Window { start, stop },
        depth: parent.depth.saturating_sub(l.depth_dec),
        history: parent.history && l.keep_history,
        condition: match &l.extra_cond {
            Some(c) => Cond::And {
                a: Box::new(inherit_c),
                b: Box::new(c.clone()),
            },
            None => inherit_c,
        },
        filter: match &l.extra_filter {
            Some(f) => Filter::And {
                a: Box::new(inherit_f),
                b: Box::new(f.clone()),
            },
            None => inherit_f,
        },
    };
    if let Some(w) = l.widen {
        crate::mutators::widen_scope(&mut sc, parent, w);
    }
    sc
}

pub(crate) fn build_chain(spec: &ChainSpec, next: &mut usize, out: &mut Vec<Grant>) {
    let root_id = format!("g{next}");
    *next += 1;
    let mut prev = Grant {
        id: root_id.clone(),
        kind: GrantKind::Delegation,
        issuer: if spec.root_by_owner {
            st(OWNER)
        } else {
            st("did:a")
        },
        grantee: spec.root_grantee.clone(),
        scope: spec.root_scope.clone(),
        parent: None,
        proof_ok: spec.root_proof_ok,
    };
    out.push(prev.clone());
    for l in &spec.links {
        let g = Grant {
            id: format!("g{next}"),
            kind: if l.relay_kind {
                GrantKind::Relay
            } else {
                GrantKind::Delegation
            },
            issuer: l
                .wrong_issuer
                .clone()
                .unwrap_or_else(|| prev.grantee.clone()),
            grantee: l.grantee.clone(),
            scope: narrow(&prev.scope, l),
            parent: Some(prev.id.clone()),
            proof_ok: l.proof_ok,
        };
        *next += 1;
        out.push(g.clone());
        prev = g;
    }
    if spec.cycle
        && let Some(root) = out.iter_mut().find(|g| g.id == root_id)
    {
        root.parent = Some(prev.id.clone());
    }
}

/// A relay grant: usually well-formed (no parent, depth 0, `process`), sometimes not.
fn relay_grant() -> BoxedStrategy<Grant> {
    (
        (
            vid(),
            other(),
            prop::bool::weighted(0.1),
            prop_oneof![4 => Just(0u64), 1 => 1u64..3],
        ),
        (
            actions(),
            prop::bool::weighted(0.8),
            window(),
            prop::bool::weighted(0.9),
            proto(),
            prop::sample::select(prefixes()),
        ),
    )
        .prop_map(
            |(
                (issuer, grantee, has_parent, depth),
                (mut actions, add_process, window, proof_ok, protocol, path),
            )| {
                if add_process && !actions.contains(&Action::Process) {
                    actions.push(Action::Process);
                }
                Grant {
                    id: st("gR"),
                    kind: GrantKind::Relay,
                    issuer,
                    grantee,
                    scope: Scope {
                        protocol,
                        path,
                        actions,
                        window,
                        depth,
                        history: false,
                        condition: Cond::Always,
                        filter: Filter::Any,
                    },
                    parent: if has_parent { Some(st("g0")) } else { None },
                    proof_ok,
                }
            },
        )
        .boxed()
}

#[derive(Debug, Clone)]
struct RecSpec {
    author: String,
    recipient: Option<String>,
    added_at: u64,
    protocol: String,
    parent_mode: u8,
}

fn rec_spec() -> BoxedStrategy<RecSpec> {
    (
        vid(),
        prop::option::weighted(0.6, vid()),
        0u64..100,
        proto(),
        0u8..10,
    )
        .prop_map(
            |(author, recipient, added_at, protocol, parent_mode)| RecSpec {
                author,
                recipient,
                added_at,
                protocol,
                parent_mode,
            },
        )
        .boxed()
}

fn build_records(specs: &[RecSpec]) -> Vec<Record> {
    let paths = all_paths();
    specs
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let id = format!("r{i}");
            let parent = match r.parent_mode {
                0..=6 => i.checked_sub(1).map(|j| format!("r{j}")),
                7 => None,
                8 => Some(st("r9")),
                _ => Some(id.clone()),
            };
            Record {
                id,
                protocol: r.protocol.clone(),
                path: paths.get(i).cloned().unwrap_or_else(|| pth(&["d"])),
                author: r.author.clone(),
                recipient: r.recipient.clone(),
                parent,
                added_at: r.added_at,
            }
        })
        .collect()
}

fn state() -> BoxedStrategy<State> {
    (
        (prop::bool::weighted(0.85), prop::bool::weighted(0.3), type_rules(2, 4), type_rules(1, 3), type_rules(1, 1)),
        (
            prop_oneof![1 => prop::collection::vec(chain_spec(), 0..=0), 5 => prop::collection::vec(chain_spec(), 1..=2)],
            prop::collection::vec(relay_grant(), 0..=1),
        ),
        prop_oneof![3 => Just(Vec::new()), 1 => prop::collection::vec((any::<Index>(), 0u64..100), 1..=2)],
        prop::collection::vec(rec_spec(), 0..=4),
        prop::collection::vec(prop::bool::weighted(0.92), 4),
        prop::collection::vec((pred(), vid()), 0..3),
        prop_oneof![3 => Just(3u64), 1 => 1u64..=4],
    )
        .prop_map(|((p1, p2, r0, r1, r2), (chains, relays), revs, recs, rel, facts, max_depth)| {
            let mut protocols = vec![Protocol { hash: st("P0"), rules: r0 }];
            if p1 {
                protocols.push(Protocol { hash: st("P1"), rules: r1 });
            }
            if p2 {
                protocols.push(Protocol { hash: st("P2"), rules: r2 });
            }
            let mut grants = Vec::new();
            let mut next = 0usize;
            for c in &chains {
                build_chain(c, &mut next, &mut grants);
            }
            grants.extend(relays);
            grants.truncate(6);
            let revoked = if grants.is_empty() {
                Vec::new()
            } else {
                revs.iter()
                    .filter_map(|(ix, t)| grants.get(ix.index(grants.len())).map(|g| (g.id.clone(), *t)))
                    .collect()
            };
            let relationships =
                VIDS.iter().zip(rel.iter()).filter(|(_, keep)| **keep).map(|(v, _)| st(v)).collect();
            State {
                owner: st(OWNER),
                protocols,
                grants,
                revoked,
                records: build_records(&recs),
                relationships,
                facts,
                max_depth,
            }
        })
        .boxed()
}

/// Raw message choices; [`build_message`] fits them to the state.
#[derive(Debug, Clone)]
struct MsgSpec {
    mode: u8,
    pick: Index,
    pick2: Index,
    author: String,
    sender_same: bool,
    sender: String,
    sealed_owner: bool,
    protocol: String,
    path: Vec<String>,
    action: Action,
    recipient: Option<String>,
    parent_mode: u8,
    grant_mode: u8,
    at: u64,
    tbias: u8,
    sig_ok: bool,
}

fn msg_spec() -> BoxedStrategy<MsgSpec> {
    (
        (
            0u8..10,
            any::<Index>(),
            any::<Index>(),
            vid(),
            prop::bool::weighted(0.85),
            vid(),
            prop::bool::weighted(0.25),
        ),
        (
            proto(),
            path(),
            action(),
            prop::option::weighted(0.4, vid()),
            0u8..4,
            0u8..4,
            0u64..100,
            0u8..9,
            prop::bool::weighted(0.95),
        ),
    )
        .prop_map(
            |(
                (mode, pick, pick2, author, sender_same, sender, sealed_owner),
                (protocol, path, action, recipient, parent_mode, grant_mode, at, tbias, sig_ok),
            )| MsgSpec {
                mode,
                pick,
                pick2,
                author,
                sender_same,
                sender,
                sealed_owner,
                protocol,
                path,
                action,
                recipient,
                parent_mode,
                grant_mode,
                at,
                tbias,
                sig_ok,
            },
        )
        .boxed()
}

/// A node time at an edge of `w` (first and last inside, just before and at the end), inside
/// it, or `raw`.
pub fn time_near(w: &Window, bias: u8, raw: u64) -> u64 {
    match bias % 9 {
        0 => w.start,
        1 => w.start.saturating_sub(1),
        2 => w.stop.map_or(raw, |s| s.saturating_sub(1)),
        3 => w.stop.unwrap_or(raw),
        4 => raw,
        _ => w
            .stop
            .map_or(w.start + 5, |s| w.start + (s.saturating_sub(w.start)) / 2),
    }
}

/// Paths the state's protocol `h` declares under `prefix`.
fn declared_under(s: &State, h: &str, prefix: &[String]) -> Vec<Vec<String>> {
    s.protocols
        .iter()
        .filter(|p| p.hash == h)
        .flat_map(|p| p.rules.iter().map(|t| t.path.clone()))
        .filter(|q| q.starts_with(prefix))
        .collect()
}

/// A declared path under `prefix` when there is one, else `fallback`.
fn pick_declared(
    s: &State,
    h: &str,
    prefix: &[String],
    pick: Index,
    fallback: Vec<String>,
) -> Vec<String> {
    let ds = declared_under(s, h, prefix);
    if ds.is_empty() {
        fallback
    } else {
        ds.get(pick.index(ds.len())).cloned().unwrap_or(fallback)
    }
}

fn build_message(s: &State, m: &MsgSpec) -> Message {
    let delegations: Vec<&Grant> = s
        .grants
        .iter()
        .filter(|g| g.kind == GrantKind::Delegation)
        .collect();
    let relays: Vec<&Grant> = s
        .grants
        .iter()
        .filter(|g| g.kind == GrantKind::Relay)
        .collect();
    let mut msg = Message {
        author: m.author.clone(),
        sender: m.sender.clone(),
        sealed_to: if m.sealed_owner {
            Custody::Owner
        } else {
            Custody::Node
        },
        protocol: m.protocol.clone(),
        path: m.path.clone(),
        action: m.action,
        recipient: m.recipient.clone(),
        parent: match m.parent_mode {
            0 => None,
            3 => Some(st("r9")),
            _ if s.records.is_empty() => None,
            _ => s
                .records
                .get(m.pick2.index(s.records.len()))
                .map(|r| r.id.clone()),
        },
        grant: match m.grant_mode {
            1 if !s.grants.is_empty() => s
                .grants
                .get(m.pick2.index(s.grants.len()))
                .map(|g| g.id.clone()),
            2 => Some(st("gX")),
            _ => None,
        },
        at: m.at,
        author_sig_ok: m.sig_ok,
    };
    let mut relay_mode = false;
    match m.mode {
        0..=2 => {
            msg.author = st(OWNER);
            if m.pick.index(8) != 0
                && let Some(pr) = s.protocols.get(m.pick.index(s.protocols.len().max(1)))
            {
                msg.protocol = pr.hash.clone();
            }
            msg.path = pick_declared(s, &msg.protocol, &[], m.pick2, msg.path.clone());
        }
        3..=7 if !delegations.is_empty() => {
            if let Some(g) = delegations.get(m.pick.index(delegations.len())) {
                msg.author = g.grantee.clone();
                msg.protocol = g.scope.protocol.clone();
                let base = if g.scope.path.is_empty() {
                    m.path.clone()
                } else {
                    g.scope.path.clone()
                };
                let guess = if m.pick2.index(2) == 0 {
                    extend(&base).unwrap_or(base)
                } else {
                    base
                };
                msg.path = pick_declared(s, &msg.protocol, &g.scope.path, m.pick2, guess);
                if !g.scope.actions.is_empty()
                    && let Some(a) = g.scope.actions.get(m.pick2.index(g.scope.actions.len()))
                {
                    msg.action = *a;
                }
                msg.grant = Some(g.id.clone());
                msg.at = time_near(&g.scope.window, m.tbias, m.at);
            }
        }
        8 if !relays.is_empty() => {
            if let Some(g) = relays.get(m.pick.index(relays.len())) {
                msg.author = g.issuer.clone();
                msg.sender = g.grantee.clone();
                msg.protocol = g.scope.protocol.clone();
                msg.path =
                    pick_declared(s, &msg.protocol, &g.scope.path, m.pick2, msg.path.clone());
                msg.at = time_near(&g.scope.window, m.tbias, m.at);
                relay_mode = true;
            }
        }
        _ => {}
    }
    if !relay_mode && m.sender_same {
        msg.sender = msg.author.clone();
    }
    msg
}

fn deny_cond() -> BoxedStrategy<Cond> {
    prop_oneof![
        4 => vid().prop_map(|v| Cond::SenderIn { vs: vec![v] }),
        3 => subject().prop_map(|who| Cond::Fact { pred: st("ban"), who }),
        3 => action().prop_map(|a| Cond::ActionIs { a }),
        2 => proto().prop_map(|h| Cond::ProtocolIs { h }),
        2 => cond(),
        1 => Just(Cond::Always),
    ]
    .boxed()
}

pub fn policy() -> BoxedStrategy<Policy> {
    let rule = (
        prop_oneof![1 => Just(Stage::Envelope), 2 => Just(Stage::Admission), 1 => Just(Stage::Post)],
        deny_cond(),
    );
    prop_oneof![
        5 => prop::collection::vec(rule.clone(), 0..=1),
        1 => prop::collection::vec(rule, 2..=6),
    ]
    .prop_map(|rs| {
        rs.into_iter()
            .enumerate()
            .map(|(i, (stage, deny))| Rule {
                id: format!("p{i}"),
                stage,
                deny,
            })
            .collect()
    })
    .boxed()
}

/// Every case kind: `decide` half the time, `route` and `visible` a quarter each.
pub fn case_body() -> BoxedStrategy<CaseBody> {
    (
        state(),
        msg_spec(),
        policy(),
        (
            0u8..4,
            any::<bool>(),
            any::<Index>(),
            any::<Index>(),
            0u8..9,
            0u64..100,
            prop::bool::weighted(0.2),
        ),
    )
        .prop_map(
            |(s, ms, p, (kind, relay, gpick, rpick, tbias, raw, fresh))| {
                let message = build_message(&s, &ms);
                match kind {
                    0 | 1 => CaseBody::Decide {
                        state: s,
                        policy: p,
                        message,
                    },
                    2 => CaseBody::Route {
                        host: if relay { Host::Relay } else { Host::Core },
                        state: s,
                        policy: p,
                        message,
                    },
                    _ => {
                        let grant = if s.grants.is_empty() {
                            None
                        } else {
                            s.grants.get(gpick.index(s.grants.len())).cloned()
                        };
                        let Some(grant) = grant else {
                            return CaseBody::Decide {
                                state: s,
                                policy: p,
                                message,
                            };
                        };
                        let record = if fresh || s.records.is_empty() {
                            None
                        } else {
                            s.records.get(rpick.index(s.records.len())).cloned()
                        };
                        let record = record.unwrap_or_else(|| Record {
                            id: st("rF"),
                            protocol: grant.scope.protocol.clone(),
                            path: extend(&grant.scope.path)
                                .unwrap_or_else(|| grant.scope.path.clone()),
                            author: message.author.clone(),
                            recipient: message.recipient.clone(),
                            parent: None,
                            added_at: raw,
                        });
                        let at = time_near(&grant.scope.window, tbias, raw);
                        CaseBody::Visible {
                            state: s,
                            grant,
                            record,
                            at,
                        }
                    }
                }
            },
        )
        .boxed()
}

/// Suites of generated inbound proofs: two classical and two post-quantum names, plus one
/// unknown name; the class and check are drawn independently.
pub const SUITES: [&str; 5] = [
    "eddsa-rdfc-2022",
    "ecdsa-jcs-2019",
    "ml-dsa-65",
    "slh-dsa-128s",
    "x-unknown-suite",
];

fn proof() -> BoxedStrategy<Proof> {
    (
        0usize..SUITES.len(),
        prop_oneof![Just(PqClass::Classical), Just(PqClass::PostQuantum)],
        prop_oneof![
            6 => Just(Check::Verified),
            1 => Just(Check::Failed),
            3 => Just(Check::Unsupported),
        ],
    )
        .prop_map(|(i, cls, check)| Proof {
            suite: st(SUITES.get(i).copied().unwrap_or("x")),
            cls,
            check,
        })
        .boxed()
}

fn strength_req() -> BoxedStrategy<Strength> {
    prop_oneof![
        Just(Strength::Classical),
        Just(Strength::PostQuantum),
        Just(Strength::Hybrid)
    ]
    .boxed()
}

/// `accept` cases (hybrid-signatures): composite half checks a quarter of the time, otherwise an
/// inbound proof set of up to five proofs under a random required strength.
// @tg: implements:: [[openspec:hybrid-signatures#Acceptance cases in the oracle]] {note: "generator"}
pub fn accept_body() -> BoxedStrategy<CaseBody> {
    prop_oneof![
        1 => (any::<bool>(), any::<bool>()).prop_map(|(ed25519, ml_dsa_65)| {
            CaseBody::Accept(AcceptCase::Composite {
                composite: CompositeCheck { ed25519, ml_dsa_65 },
            })
        }),
        3 => (strength_req(), prop::collection::vec(proof(), 0..=5))
            .prop_map(|(required, proofs)| CaseBody::Accept(AcceptCase::Inbound { required, proofs })),
    ]
    .boxed()
}

/// A deterministic source of generated cases.
pub struct Gen {
    strategy: BoxedStrategy<CaseBody>,
    seed: u64,
}

impl Gen {
    /// Authorization cases: `decide`, `route` and `visible`.
    pub fn new(seed: u64) -> Self {
        Self {
            strategy: case_body(),
            seed,
        }
    }

    /// `accept` cases.
    pub fn accept(seed: u64) -> Self {
        Self {
            strategy: accept_body(),
            seed,
        }
    }

    /// `query-view` cases (m1-records-api).
    pub fn query_view(seed: u64) -> Self {
        Self {
            strategy: crate::query_gen::view_body(),
            seed,
        }
    }

    /// `query-noninterference` cases.
    pub fn query_noninterference(seed: u64) -> Self {
        Self {
            strategy: crate::query_gen::noninterference_body(),
            seed,
        }
    }

    /// `query-subscribe` cases.
    pub fn query_subscribe(seed: u64) -> Self {
        Self {
            strategy: crate::query_gen::subscribe_body(),
            seed,
        }
    }

    /// `relationship-step` cases (m2-relay-relationships).
    pub fn relationship_step(seed: u64) -> Self {
        Self {
            strategy: crate::rel_gen::step_body(),
            seed,
        }
    }

    /// `relationship-trace` cases.
    pub fn relationship_trace(seed: u64) -> Self {
        Self {
            strategy: crate::rel_gen::trace_body(),
            seed,
        }
    }

    /// `relationship-admission` cases.
    pub fn relationship_admission(seed: u64) -> Self {
        Self {
            strategy: crate::rel_gen::admission_body(),
            seed,
        }
    }

    /// `ORACLE_SEED`, or a fixed default.
    /// `mailbox-trace` cases (m2-mailbox task 6.1).
    pub fn mailbox_trace(seed: u64) -> Self {
        Self {
            strategy: crate::mb_gen::trace_body(),
            seed,
        }
    }

    /// `sync-export` cases (m3-sync task 5.6).
    pub fn sync_export(seed: u64) -> Self {
        Self {
            strategy: crate::sync_gen::export_body(),
            seed,
        }
    }

    /// `sync-import` cases.
    pub fn sync_import(seed: u64) -> Self {
        Self {
            strategy: crate::sync_gen::import_body(),
            seed,
        }
    }

    /// `sync-trace` cases.
    pub fn sync_trace(seed: u64) -> Self {
        Self {
            strategy: crate::sync_gen::trace_body(),
            seed,
        }
    }

    pub fn env_seed() -> u64 {
        std::env::var("ORACLE_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x0c2e_d2a0)
    }

    /// Authorization cases seeded by [`Gen::env_seed`].
    pub fn from_env() -> Self {
        Self::new(Self::env_seed())
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// The value tree of case `i`.
    pub fn tree(&self, i: u64) -> Result<Box<dyn ValueTree<Value = CaseBody>>, String> {
        let mut bytes = [0u8; 32];
        for (b, x) in bytes
            .iter_mut()
            .zip(self.seed.to_le_bytes().iter().chain(i.to_le_bytes().iter()))
        {
            *b = *x;
        }
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &bytes),
        );
        self.strategy
            .new_tree(&mut runner)
            .map_err(|e| e.to_string())
    }

    pub fn case(&self, i: u64) -> Result<CaseBody, String> {
        self.tree(i).map(|t| t.current())
    }
}

/// Shrink a failing tree: the simplest value that still fails, within `budget` checks.
pub fn shrink(
    tree: &mut dyn ValueTree<Value = CaseBody>,
    fails: &mut dyn FnMut(&CaseBody) -> bool,
    budget: usize,
) -> CaseBody {
    let mut best = tree.current();
    if !tree.simplify() {
        return best;
    }
    for _ in 0..budget {
        let cur = tree.current();
        if fails(&cur) {
            best = cur;
            if !tree.simplify() {
                break;
            }
        } else if !tree.complicate() {
            break;
        }
    }
    best
}
