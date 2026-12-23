//! The store-backed records API (m1-records-api tasks 5.1-5.5) over a native owner store: the
//! query suite against its recorded answers, store responses against the model's over the same
//! owner file, paging, `NotFound`, subscriptions and the watchdog.
#![cfg(not(target_family = "wasm"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_types
)]

mod suite;

use std::sync::Arc;

use cz_store::{OpenMode, OwnerStore, StoreHost};
use cz_store_native::NativeHost;

pub fn fresh_store() -> (tempfile::TempDir, OwnerStore) {
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let store = OwnerStore::open(host, &suite::owner().did, OpenMode::Create).unwrap();
    (dir, store)
}

/// The suite's answers equal the recorded ones (`CZ_QUERY_BLESS=1` records them).
#[test]
fn suite_matches_expected() {
    let (_dir, store) = fresh_store();
    let lines = suite::run(store);
    let got = lines.join("\n") + "\n";
    if std::env::var_os("CZ_QUERY_BLESS").is_some() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/suite/expected.txt");
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want: Vec<&str> = suite::EXPECTED.lines().collect();
    assert_eq!(lines.len(), want.len(), "{got}");
    for (g, w) in lines.iter().zip(want) {
        assert_eq!(g, w);
    }
}

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cz_core::watchdog::{Clock, IncidentLog, Watchdog};
use cz_model::query::{Err, Principal, QFilter, Req, Request, Response};
use cz_query::store::{QueryError, StoreSubscription, load_file, principal_of};
use serde_json::{Value, json};
use suite::{Story, World, admitted, at, ms, op, revoke_msg};

/// A fresh store with the suite's story ingested.
fn story() -> (tempfile::TempDir, World, Story) {
    let (dir, store) = fresh_store();
    let w = World::new(store);
    let s = suite::build(&w, &mut |_, _| {});
    (dir, w, s)
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn ids(page: &Value) -> Vec<String> {
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["record"]["id"].as_str().unwrap().to_string())
        .collect()
}

fn query(q: Request) -> Req {
    Req::Query { q }
}

fn all(limit: u64) -> Request {
    Request {
        filter: QFilter::Any,
        as_of: None,
        as_at: None,
        limit,
        cursor: None,
    }
}

/// The store-backed `respond` equals the model's `respond` over the owner file loaded from the
/// same store, for every principal of the story, request shape and time.
#[test]
fn store_respond_equals_model_respond() {
    let (_dir, w, s) = story();
    let authz = w.authz();
    let file = load_file(&w.store, &authz).unwrap();
    let mut reqs = vec![
        query(all(100)),
        query(all(2)),
        query(Request {
            as_at: Some(ms(at(6_500))),
            ..all(100)
        }),
        query(Request {
            as_of: Some(1_803_081_600),
            ..all(100)
        }),
        query(Request {
            filter: QFilter::PathUnder {
                p: vec!["notes".into(), "a".into()],
            },
            ..all(100)
        }),
        query(all(0)),
    ];
    for id in [
        &s.n1, &s.n1b, &s.n2, &s.n3, &s.secret, &s.early, &s.n5, &s.missing,
    ] {
        reqs.push(Req::Read { id: id.to_string() });
    }
    let mut compared = 0;
    for grant in [None, Some(s.g1.as_str()), Some(s.g2.as_str())] {
        let p = principal_of(&authz, grant).unwrap();
        for t in [at(5_500), at(8_500), at(20_000)] {
            for r in &reqs {
                let store = cz_query::store::respond(&w.store, &authz, &p, r, ms(t)).unwrap();
                let model = cz_query::respond(&file, &p, r, ms(t)).unwrap();
                assert_eq!(store, model, "{grant:?} at {t:?}: {r:?}");
                compared += 1;
            }
        }
    }
    assert_eq!(compared, 3 * 3 * 14);
}

/// Store answers agree with the Lean model (`Credenza.Query.respond`) on the owner file loaded
/// from the store.
// @tg: verifies:: [[openspec:record-queries#Query results are visible to the caller#Record outside the grant's path]]
#[test]
fn store_answers_agree_lean_oracle() {
    let (_dir, w, s) = story();
    let authz = w.authz();
    let file = load_file(&w.store, &authz).unwrap();
    let mut bodies = Vec::new();
    let mut answers = Vec::new();
    for grant in [None, Some(s.g1.as_str()), Some(s.g2.as_str())] {
        let p = principal_of(&authz, grant).unwrap();
        for r in [
            query(all(100)),
            query(all(3)),
            query(Request {
                as_at: Some(ms(at(6_500))),
                ..all(100)
            }),
            Req::Read {
                id: s.secret.to_string(),
            },
            Req::Read {
                id: s.n2.to_string(),
            },
        ] {
            let t = ms(at(20_000));
            answers.push(cz_query::store::respond(&w.store, &authz, &p, &r, t).unwrap());
            bodies.push(cz_model::CaseBody::QueryView {
                state: file.clone(),
                principal: p.clone(),
                request: r.into(),
                at: t,
            });
        }
    }
    let lean = cz_oracle::lean::LeanRunner::locate().expect("set CZ_ORACLE_LEAN");
    let lines: Vec<String> = bodies
        .iter()
        .enumerate()
        .map(|(i, b)| cz_oracle::runner::case_line(&format!("cz-query/{i}"), b).unwrap())
        .collect();
    let out = lean.run(&lines).unwrap();
    assert_eq!(out.len(), answers.len());
    for (i, (l, a)) in out.iter().zip(&answers).enumerate() {
        assert_eq!(
            l["result"],
            json!({ "response": serde_json::to_value(a).unwrap() }),
            "case {i}"
        );
    }
}

// --- 5.2 paging ------------------------------------------------------------------------------

/// Following `next` tokens pages through every visible record once, in `(addedAt, id)` order,
/// with records admitted between pages appearing on later pages and none repeated.
// @tg: verifies:: [[openspec:record-queries#Pagination is stable under appends#Differential pagination under appends]]
#[test]
fn paging_follows_cursor_tokens_across_appends() {
    let (_dir, w, _s) = story();
    let o = &w.owner;
    let mut seen: Vec<String> = Vec::new();
    let mut cursor = Value::Null;
    let mut t = at(20_000);
    for page in 0..20 {
        let r = parse(&w.query(None, &json!({"limit": 2, "cursor": cursor}), t));
        let rows = ids(&r);
        assert!(rows.len() <= 2);
        seen.extend(rows);
        cursor = r["next"].clone();
        if cursor.is_null() {
            break;
        }
        if page < 3 {
            // an append between pages, after every key paged so far
            t = at(20_000 + 1_000 * (page + 1));
            let data = format!("{{\"page\":{page}}}");
            admitted(&w.send(
                op(
                    o,
                    "create",
                    &["notes"],
                    None,
                    Some(("application/json", data.as_bytes())),
                ),
                t,
            ));
        }
    }
    assert!(cursor.is_null(), "paging did not end");
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "a row was repeated");
    let everything = ids(&parse(&w.query(None, &json!({}), t)));
    assert_eq!(
        seen, everything,
        "pages differ from one query of everything"
    );
}

/// `limit` is 1..1000: 0 and 1001 are `InvalidQuery { field: "limit" }`, before anything is read.
// @tg: verifies:: [[openspec:record-queries#Invalid requests are rejected before evaluation#Limit out of range]]
#[test]
fn paging_limit_bounds() {
    let (_dir, w, s) = story();
    let t = at(20_000);
    for g in [None, Some(s.g1.as_str())] {
        for bad in [0u64, 1001, 5000] {
            assert_eq!(
                w.query(g, &json!({"limit": bad}), t),
                r#"{"error":"InvalidQuery","field":"limit"}"#
            );
        }
        for good in [1u64, 1000] {
            assert!(parse(&w.query(g, &json!({"limit": good}), t))["rows"].is_array());
        }
    }
    // the default limit is 100
    let r = parse(&w.query(None, &json!({}), t));
    assert!(r["rows"].as_array().unwrap().len() <= 100);
}

/// A cursor token that is not one this API issued is `InvalidQuery { field: "cursor" }`.
// @tg: verifies:: [[openspec:record-queries#Pagination is stable under appends#Tampered cursor]]
#[test]
fn paging_tampered_cursor_is_invalid() {
    let (_dir, w, _s) = story();
    let t = at(20_000);
    let next = parse(&w.query(None, &json!({"limit": 1}), t))["next"]
        .as_str()
        .unwrap()
        .to_string();
    let mut tampered = next.clone();
    tampered.push('A');
    for c in [tampered.as_str(), "not-a-cursor", "", "eyJhIjoxfQ"] {
        assert_eq!(
            w.query(None, &json!({"cursor": c}), t),
            r#"{"error":"InvalidQuery","field":"cursor"}"#,
            "{c}"
        );
    }
    assert!(parse(&w.query(None, &json!({"cursor": next}), t))["rows"].is_array());
}

/// `asOf` selects by the content's valid time; `asAt` reads the owner file as of a node time and
/// may not be after the evaluation time.
// @tg: verifies:: [[openspec:record-queries#Valid time selects with asOf#Credential valid on a date]]
#[test]
fn paging_as_of_and_as_at() {
    let (_dir, w, s) = story();
    let t = at(20_000);
    let n1 = s.n1.to_string();
    let n1b = s.n1b.to_string();
    let n2 = s.n2.to_string();
    // as of now, n1 is superseded; as at 6.5 s it is present and valid on 2027-02-20 only
    let past = |as_of: u64| {
        ids(&parse(&w.query(
            None,
            &json!({"asAt": ms(at(6_500)), "asOf": as_of}),
            t,
        )))
    };
    assert!(past(1_803_081_600).contains(&n1)); // 2027-02-20
    assert!(!past(1_801_440_000 - 1).contains(&n1)); // 2027-01-31T23:59:59Z
    assert!(past(1_801_440_000).contains(&n1)); // 2027-02-01, its validFrom
    assert!(past(1_803_859_200 - 1).contains(&n1));
    assert!(!past(1_803_859_200).contains(&n1)); // 2027-03-01, its validUntil (exclusive)
    // n2 is valid from 2027-02-15 without end
    let now = |as_of: u64| ids(&parse(&w.query(None, &json!({"asOf": as_of}), t)));
    assert!(!now(1_802_649_600 - 1).contains(&n2));
    assert!(now(1_802_649_600).contains(&n2));
    assert!(now(4_000_000_000).contains(&n2));
    // asAt before the update: n1, not its replacement
    let before = ids(&parse(&w.query(None, &json!({"asAt": ms(at(7_500))}), t)));
    assert!(before.contains(&n1) && !before.contains(&n1b));
    let after = ids(&parse(&w.query(None, &json!({"asAt": ms(at(8_000))}), t)));
    assert!(!after.contains(&n1) && after.contains(&n1b));
    assert_eq!(
        w.query(None, &json!({"asAt": ms(t) + 1}), t),
        r#"{"error":"InvalidQuery","field":"asAt"}"#
    );
}

/// `total` counts every visible match: records the grantee cannot see do not change it.
// @tg: verifies:: [[openspec:record-queries#Responses depend only on the grantee view#Count does not leak]]
#[test]
fn paging_total_does_not_count_invisible_records() {
    let (_dir, w, s) = story();
    let o = &w.owner;
    let t = at(30_000);
    let before = w.query(Some(&s.g1), &json!({"limit": 1}), t);
    for k in 0..3 {
        let data = format!("{{\"k\":{k}}}");
        admitted(&w.send(
            op(
                o,
                "create",
                &["secret"],
                None,
                Some(("application/json", data.as_bytes())),
            ),
            at(21_000 + k),
        ));
    }
    assert_eq!(w.query(Some(&s.g1), &json!({"limit": 1}), t), before);
    assert_ne!(
        w.query(None, &json!({"limit": 1}), t),
        w.query(None, &json!({"limit": 1}), at(20_000))
    );
}

/// A query under a grant delegated from a revoked grant returns no rows from the revocation's node
/// time on, and is unaffected before it.
// @tg: verifies:: [[openspec:record-queries#Revocation ends query access#Parent revoked]]
#[test]
fn paging_parent_revoked_returns_zero_rows() {
    let (_dir, store) = fresh_store();
    let w = World::new(store);
    let o = &w.owner;
    let mut root_scope = suite::read_scope(&["notes"], true);
    root_scope.may_delegate = Some(1);
    let g1v = suite::grant(o, &w.a.did, root_scope);
    let g1 = suite::id_of(&g1v);
    admitted(&w.send(suite::grant_msg(o, &g1v), at(1_000)));
    let g2v = suite::delegation(
        &w.a,
        &w.b.did,
        suite::read_scope(&["notes"], true),
        Some(&g1),
    );
    let g2 = suite::id_of(&g2v);
    admitted(&w.send(suite::grant_msg(&w.a, &g2v), at(2_000)));
    let n = admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"n":1}"#)),
        ),
        at(3_000),
    ));
    let before = parse(&w.query(Some(&g2), &json!({}), at(99_999)));
    assert_eq!(ids(&before), [n.to_string()]);
    admitted(&w.send(revoke_msg(o, &g1), at(100_000)));
    assert_eq!(
        w.query(Some(&g2), &json!({}), at(100_000)),
        r#"{"next":null,"rows":[],"total":0}"#
    );
    assert_eq!(
        w.read(Some(&g2), &n, at(100_000)),
        r#"{"error":"NotFound"}"#
    );
    // evaluated before the revocation: unaffected
    assert_eq!(parse(&w.query(Some(&g2), &json!({}), at(99_999))), before);
}

// --- 5.3 NotFound ----------------------------------------------------------------------------

/// A grantee's read of a missing, an invisible, a retracted and an out-of-window record answers
/// the same bytes: `{"error":"NotFound"}`.
// @tg: verifies:: [[openspec:record-queries#Read hides existence#Invisible versus nonexistent]]
#[test]
fn read_notfound_is_byte_identical() {
    let (_dir, w, s) = story();
    let t = at(20_000);
    let g1 = Some(s.g1.as_str());
    let answers = [
        w.read(g1, &s.missing, t),
        w.read(g1, &s.secret, t),
        w.read(g1, &s.n3, t),
        w.read(g1, &s.early, t),
        w.read(g1, &s.n1, t),
    ];
    for a in &answers {
        assert_eq!(a.as_bytes(), br#"{"error":"NotFound"}"#);
    }
    // the same records exist: the owner reads the invisible and out-of-window ones
    assert!(parse(&w.read(None, &s.secret, t))["row"].is_object());
    assert!(parse(&w.read(None, &s.early, t))["row"].is_object());
    assert!(parse(&w.read(g1, &s.n2, t))["row"].is_object());
}

/// A revoked grantee looking into the past (`asAt` before the revocation) sees nothing.
// @tg: verifies:: [[openspec:record-queries#Transaction-time travel never revives access#Revoked grantee looks into the past]]
// @tg: verifies:: [[openspec:record-queries#Every visible match is returned#Empty view]]
#[test]
fn read_notfound_after_revocation_even_as_at_past() {
    let (_dir, w, s) = story();
    let t = at(20_000);
    let g2 = Some(s.g2.as_str());
    assert!(!ids(&parse(&w.query(g2, &json!({}), at(8_500)))).is_empty());
    // an empty view answers an empty page
    assert_eq!(
        w.query(g2, &json!({"asAt": ms(at(8_500))}), t),
        r#"{"next":null,"rows":[],"total":0}"#
    );
    assert_eq!(w.read(g2, &s.n2, t), r#"{"error":"NotFound"}"#);
}

// --- 5.4 subscriptions -----------------------------------------------------------------------

/// A grantee's subscription delivers each visible admission after its opening once, in node-time
/// order, filtered; the owner's delivers every admission.
// @tg: verifies:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions#Differential subscription]]
#[test]
fn subscribe_delivers_visible_admissions_once() {
    let (_dir, w, s) = story();
    let o = &w.owner;
    let mut sub_a = w.subscribe(Some(&s.g1), at(20_000), QFilter::Any);
    let mut sub_o = w.subscribe(None, at(20_000), QFilter::Any);
    let mut sub_path = w.subscribe(
        Some(&s.g1),
        at(20_000),
        QFilter::PathUnder {
            p: vec!["notes".into(), "a".into()],
        },
    );
    let visible = admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"v":1}"#)),
        ),
        at(21_000),
    ));
    let hidden = admitted(&w.send(
        op(
            o,
            "create",
            &["secret"],
            None,
            Some(("application/json", br#"{"v":2}"#)),
        ),
        at(22_000),
    ));
    let deep = admitted(&w.send(
        op(
            o,
            "create",
            &["notes", "a"],
            None,
            Some(("application/json", br#"{"v":3}"#)),
        ),
        at(23_000),
    ));
    let deliver = |c: &cz_store::Cid| format!(r#"{{"id":"{c}","t":"deliver"}}"#);
    assert_eq!(w.poll(&mut sub_a), [deliver(&visible), deliver(&deep)]);
    assert_eq!(w.poll(&mut sub_a), Vec::<String>::new(), "delivered twice");
    assert_eq!(w.poll(&mut sub_path), [deliver(&deep)]);
    assert_eq!(
        w.poll(&mut sub_o),
        [deliver(&visible), deliver(&hidden), deliver(&deep)]
    );
}

/// Records admitted at or before the opening node time are not delivered.
#[test]
fn subscribe_skips_records_before_opening() {
    let (_dir, w, s) = story();
    let mut sub = w.subscribe(Some(&s.g1), at(20_000), QFilter::Any);
    assert!(w.poll(&mut sub).is_empty());
    assert!(!sub.is_ended());
}

/// Revoking a grant outside the subscription's chain does not end it.
#[test]
fn subscribe_survives_other_revocations() {
    let (_dir, w, s) = story();
    let o = &w.owner;
    let mut sub = w.subscribe(Some(&s.g1), at(9_500), QFilter::Any);
    // g2 was revoked at 9 s, before opening: not an event of this stream
    let n = admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"v":9}"#)),
        ),
        at(21_000),
    ));
    let got = w.poll(&mut sub);
    assert!(
        got.contains(&format!(r#"{{"id":"{n}","t":"deliver"}}"#)),
        "{got:?}"
    );
    assert!(!sub.is_ended());
}

/// Task 5.4a: a grantee's open subscription under `g1` ends with `ended { reason:
/// "grant-revoked" }` when `g1` is revoked through ingest, and nothing committed after the
/// revocation is delivered under it.
// @tg: verifies:: [[openspec:grant-lifecycle#Revocation removes read access immediately#Open subscription]]
// @tg: verifies:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions#Revocation closes the stream]]
#[test]
fn subscription_ends_on_grant_revocation() {
    let (_dir, w, s) = story();
    let o = &w.owner;
    let mut sub: StoreSubscription = w.subscribe(Some(&s.g1), at(20_000), QFilter::Any);
    let before = admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"r":1}"#)),
        ),
        at(21_000),
    ));
    admitted(&w.send(revoke_msg(o, &s.g1), at(22_000)));
    // committed after tr, visible under g1 had it not been revoked
    admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"r":2}"#)),
        ),
        at(23_000),
    ));
    assert_eq!(
        w.poll(&mut sub),
        [
            format!(r#"{{"id":"{before}","t":"deliver"}}"#),
            r#"{"reason":"grant-revoked","t":"ended"}"#.to_string(),
        ]
    );
    assert!(sub.is_ended());
    admitted(&w.send(
        op(
            o,
            "create",
            &["notes"],
            None,
            Some(("application/json", br#"{"r":3}"#)),
        ),
        at(24_000),
    ));
    assert!(w.poll(&mut sub).is_empty(), "delivered after the end");
    // and the grantee's queries see nothing any more
    assert_eq!(
        w.query(Some(&s.g1), &json!({}), at(25_000)),
        r#"{"next":null,"rows":[],"total":0}"#
    );
}

// --- 5.5 watchdog ----------------------------------------------------------------------------

/// A clock that advances one second each time it is read.
struct Stepping(AtomicU64);

impl Clock for Stepping {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

/// A forced overrun answers `InternalError` with an opaque incident id and raises exactly one
/// operator incident; nothing of the view is returned.
#[test]
fn watchdog_forced_overrun_is_internal_error() {
    let (_dir, w, s) = story();
    let authz = w.authz();
    let clock = Stepping(AtomicU64::new(0));
    let log = IncidentLog::new();
    let watchdog = Watchdog::new(&clock, &log, Duration::from_millis(1));
    let p = principal_of(&authz, Some(&s.g1)).unwrap();
    let r = query(all(10));
    let err = cz_query::store::respond_under(&w.store, &authz, &p, &r, ms(at(20_000)), &watchdog)
        .unwrap_err();
    let QueryError::Internal(e) = err else {
        panic!("{err:?}")
    };
    let incidents = log.incidents();
    assert_eq!(incidents.len(), 1, "{incidents:?}");
    assert_eq!(e.incident, incidents[0].id);
    assert!(e.incident.starts_with("inc-"));
    assert_eq!(
        e.to_string(),
        format!("InternalError: incident {}", e.incident)
    );

    // the model-level respond under the same kind of watchdog
    let file = load_file(&w.store, &authz).unwrap();
    let log2 = IncidentLog::new();
    let w2 = Watchdog::new(&clock, &log2, Duration::from_millis(1));
    let e2 = cz_query::respond_under(&file, &p, &r, ms(at(20_000)), &w2).unwrap_err();
    assert_eq!(log2.incidents().len(), 1);
    assert_eq!(e2.incident, log2.incidents()[0].id);
}

/// Within its limit the watchdog stays quiet and invalid requests never start it.
#[test]
fn watchdog_quiet_within_limit_and_for_invalid_requests() {
    let (_dir, w, _s) = story();
    let authz = w.authz();
    let clock = Stepping(AtomicU64::new(0));
    let log = IncidentLog::new();
    let quiet = Watchdog::new(&clock, &log, Duration::from_secs(1_000_000));
    let r = query(all(10));
    assert!(matches!(
        cz_query::store::respond_under(
            &w.store,
            &authz,
            &Principal::Owner,
            &r,
            ms(at(20_000)),
            &quiet
        ),
        Ok(Response::Page { .. })
    ));
    let strict = Watchdog::new(&clock, &log, Duration::ZERO);
    assert_eq!(
        cz_query::store::respond_under(
            &w.store,
            &authz,
            &Principal::Owner,
            &query(all(0)),
            ms(at(20_000)),
            &strict
        )
        .unwrap(),
        Response::Error {
            e: Err::InvalidQuery {
                field: "limit".into()
            }
        }
    );
    assert!(log.incidents().is_empty());
    assert!(cz_query::watchdog_limit(&query(all(1000))) > cz_query::watchdog_limit(&query(all(1))));
}
