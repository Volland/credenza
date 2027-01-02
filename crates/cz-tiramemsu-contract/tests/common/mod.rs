//! The fixture of every contract test (task 2.2): a root `p`, a source peer `src` on the backend
//! under test holding G1 (node custody), G2 (owner custody), default-graph statements and a closure
//! that spans G1 and G2, and a fresh receiver peer `dst`.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tiramemsu::{
    AssertOpts, Backend, CanonId, ChangeSet, Db, Eid, ExportFilter, ExportOptions, ForkOptions,
    OpenOptions, TxOptions, Valid, Value,
};

pub const G1: &str = "node";
pub const G2: &str = "owner";

pub fn iri(s: &str) -> Value {
    Value::iri(format!("urn:credenza:contract:{s}"))
}

/// The backends the contract holds on.
pub const BACKENDS: [Backend; 2] = [Backend::Sqlite, Backend::Redb];

fn open_on(dir: &std::path::Path, name: &str, backend: Backend) -> Db {
    Db::open(
        dir.join(name),
        OpenOptions {
            backend,
            ..OpenOptions::default()
        },
    )
    .unwrap()
}

/// A peer fork of `root` on `backend`, forked in place and converted when it differs.
fn peer_on(root: &Db, dir: &std::path::Path, name: &str, backend: Backend) -> Db {
    let info = root
        .fork(dir.join(format!("{name}.src")), &ForkOptions::default())
        .unwrap();
    if backend == Backend::Sqlite {
        Db::open(&info.path, OpenOptions::default()).unwrap()
    } else {
        tiramemsu::convert(&info.path, &dir.join(name), backend).unwrap();
        open_on(dir, name, backend)
    }
}

pub struct Fixture {
    pub _dir: tempfile::TempDir,
    pub root: Db,
    pub src: Db,
    pub dst: Db,
    /// The local transaction the source had before the scenario's writes.
    pub base_t: u64,
    /// Transactions of the scenario: G1 in `t_a` and `t_c`, G2 in `t_b`.
    pub t_a: u64,
    pub t_b: u64,
    pub t_c: u64,
    pub g1_a: Eid,
    pub g2_b: Eid,
    pub default_b: Eid,
    pub g1_c: Eid,
    /// The G1 statement (transaction `t_c`) that layers on the G2 statement `g2_b`.
    pub spanning: Eid,
}

pub fn put(db: &Db, graph: Option<&str>, s: &str, p: &str, o: &str) -> Eid {
    let mut eid = Eid::new(0);
    db.transact(TxOptions::default(), |tx| {
        let a = tx.assert(iri(s), iri(p), Value::str(o), Valid::ALWAYS)?;
        eid = a.eid();
        if let Some(g) = graph {
            tx.add_to_graph(a.eid(), iri(g), AssertOpts::default())?;
        }
        Ok(())
    })
    .unwrap();
    eid
}

/// Builds the fixture on `backend`: the source reaches transaction 50 before the scenario, then G1
/// changes in transactions 51 and 53 and G2 in 52 (design D1, the incremental-cursor scenario).
pub fn fixture(backend: Backend) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = open_on(dir.path(), "p.db", Backend::Sqlite);
    let src = peer_on(&root, dir.path(), "src.db", backend);
    let dst = peer_on(&root, dir.path(), "dst.db", backend);
    root.make_peer(&src).unwrap();
    root.make_peer(&dst).unwrap();
    // filler, so the scenario's cursor is the documented 50
    let mut n = 0;
    while src.last_t().unwrap() < 50 {
        put(&src, None, "filler", "n", &format!("{n}"));
        n += 1;
    }
    let base_t = src.last_t().unwrap();
    assert_eq!(base_t, 50, "the filler lands exactly on transaction 50");
    let g1_a = put(&src, Some(G1), "a", "p", "one");
    let t_a = src.last_t().unwrap();
    let mut g2_b = Eid::new(0);
    let mut default_b = Eid::new(0);
    src.transact(TxOptions::default(), |tx| {
        let b = tx.assert(iri("b"), iri("p"), Value::str("two"), Valid::ALWAYS)?;
        g2_b = b.eid();
        tx.add_to_graph(b.eid(), iri(G2), AssertOpts::default())?;
        default_b = tx
            .assert(iri("d"), iri("p"), Value::str("default"), Valid::ALWAYS)?
            .eid();
        Ok(())
    })
    .unwrap();
    let t_b = src.last_t().unwrap();
    let mut g1_c = Eid::new(0);
    let mut spanning = Eid::new(0);
    src.transact(TxOptions::default(), |tx| {
        let c = tx.assert(iri("c"), iri("p"), Value::str("three"), Valid::ALWAYS)?;
        g1_c = c.eid();
        tx.add_to_graph(c.eid(), iri(G1), AssertOpts::default())?;
        let l = tx.assert(g2_b, iri("note"), Value::str("layer"), Valid::ALWAYS)?;
        spanning = l.eid();
        tx.add_to_graph(l.eid(), iri(G1), AssertOpts::default())?;
        Ok(())
    })
    .unwrap();
    let t_c = src.last_t().unwrap();
    Fixture {
        _dir: dir,
        root,
        src,
        dst,
        base_t,
        t_a,
        t_b,
        t_c,
        g1_a,
        g2_b,
        default_b,
        g1_c,
        spanning,
    }
}

/// Export options for a set of named graphs.
pub fn graphs(names: &[&str]) -> ExportOptions {
    ExportOptions {
        filter: Some(ExportFilter {
            graphs: names
                .iter()
                .map(|g| format!("urn:credenza:contract:{g}"))
                .collect(),
            predicates: vec![],
        }),
        ..Default::default()
    }
}

/// The counters of the statements a change set carries, without transaction metadata.
pub fn statement_counters(cs: &ChangeSet) -> Vec<u64> {
    let mut v: Vec<u64> = cs
        .statements
        .iter()
        .filter(|s| !matches!(s.s, tiramemsu::CTerm::Tx(_)) && s.p.lexical() != IN_GRAPH)
        .map(|s| s.id.counter)
        .collect();
    v.sort_unstable();
    v
}

pub const IN_GRAPH: &str = "urn:tiramemsu:sys:inGraph";

/// The graphs a change set places statements in, by their `sys:inGraph` rows.
pub fn graphs_named(cs: &ChangeSet) -> Vec<String> {
    let mut v: Vec<String> = cs
        .statements
        .iter()
        .filter(|s| s.p.lexical() == IN_GRAPH)
        .map(|s| match &s.o {
            tiramemsu::CTerm::Value(v) => v.lexical(),
            other => format!("{other:?}"),
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn canon_counters(ids: &[CanonId]) -> Vec<u64> {
    let mut v: Vec<u64> = ids.iter().map(|i| i.counter).collect();
    v.sort_unstable();
    v
}

/// (canonical id, content, valid time, retracted, retraction kind) of the statements of `graph`
/// (all graphs when `None`), read back from an export of the file.
pub fn canonical_set(db: &Db, graph: Option<&str>) -> Vec<String> {
    let opts = graph.map_or_else(ExportOptions::default, |g| graphs(&[g]));
    let cs = db.export_changes(0, &opts).unwrap();
    let retractions: std::collections::HashMap<CanonId, String> = cs
        .retractions
        .iter()
        .map(|r| (r.id, format!("{:?}", r.kind)))
        .collect();
    let show = |t: &tiramemsu::CTerm| match t {
        tiramemsu::CTerm::Value(v) => v.lexical(),
        tiramemsu::CTerm::Stmt(c) => format!("stmt:{c}"),
        tiramemsu::CTerm::Node(c) => format!("node:{c}"),
        tiramemsu::CTerm::BNode(c) => format!("bnode:{c}"),
        tiramemsu::CTerm::Tx(c) => format!("tx:{c}"),
    };
    let mut out: Vec<String> = cs
        .statements
        .iter()
        .filter(|s| !matches!(s.s, tiramemsu::CTerm::Tx(_)))
        .map(|s| {
            format!(
                "{} {}|{}|{} valid={:?} retracted={}",
                s.id,
                show(&s.s),
                s.p.lexical(),
                show(&s.o),
                s.valid,
                retractions.get(&s.id).map_or("no", String::as_str),
            )
        })
        .collect();
    out.sort();
    out
}
