//! Mutations of generated cases used by the Differential scenarios and the metamorphic suites.
//! Each changes one thing and leaves the rest of the case as it was.

use cz_model::{
    Action, CaseBody, Cond, Custody, Filter, Grant, Message, Policy, Rule, Scope, State, Time,
};

/// The state of an authorization case (`decide`, `route`, `visible`); `accept` and record-query
/// cases have none.
pub fn state_of(b: &CaseBody) -> Option<&State> {
    match b {
        CaseBody::Decide { state, .. }
        | CaseBody::Route { state, .. }
        | CaseBody::Visible { state, .. } => Some(state),
        CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => None,
    }
}

pub fn state_mut(b: &mut CaseBody) -> Option<&mut State> {
    match b {
        CaseBody::Decide { state, .. }
        | CaseBody::Route { state, .. }
        | CaseBody::Visible { state, .. } => Some(state),
        CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => None,
    }
}

pub fn message_of(b: &CaseBody) -> Option<&Message> {
    match b {
        CaseBody::Decide { message, .. } | CaseBody::Route { message, .. } => Some(message),
        CaseBody::Visible { .. }
        | CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => None,
    }
}

pub fn message_mut(b: &mut CaseBody) -> Option<&mut Message> {
    match b {
        CaseBody::Decide { message, .. } | CaseBody::Route { message, .. } => Some(message),
        CaseBody::Visible { .. }
        | CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => None,
    }
}

pub fn policy_mut(b: &mut CaseBody) -> Option<&mut Policy> {
    match b {
        CaseBody::Decide { policy, .. } | CaseBody::Route { policy, .. } => Some(policy),
        CaseBody::Visible { .. }
        | CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => None,
    }
}

/// Make `child` wider than `parent` in one of six ways.
pub fn widen_scope(child: &mut Scope, parent: &Scope, how: u8) {
    match how % 6 {
        0 => {
            let extra = [Action::Delete, Action::Update, Action::Create, Action::Read]
                .into_iter()
                .find(|a| !parent.actions.contains(a));
            child.actions.extend(extra);
        }
        1 => child.window.start = parent.window.start.saturating_sub(5),
        2 => child.depth = parent.depth,
        3 => child.history = true,
        4 => {
            child.path = parent.path.clone();
            child.path.pop();
        }
        _ => child.protocol = format!("{}x", parent.protocol),
    }
}

/// Indices of grants that have a parent present in the state.
fn child_links(s: &State) -> Vec<(usize, usize)> {
    s.grants
        .iter()
        .enumerate()
        .filter_map(|(i, g)| {
            let p = g.parent.as_ref()?;
            s.grants.iter().position(|q| &q.id == p).map(|j| (i, j))
        })
        .collect()
}

fn with_link(b: &mut CaseBody, which: usize, f: impl FnOnce(&mut Grant, &Grant)) -> bool {
    let Some(s) = state_mut(b) else {
        return false;
    };
    let links = child_links(s);
    if links.is_empty() {
        return false;
    }
    let Some(&(i, j)) = links.get(which % links.len()) else {
        return false;
    };
    let Some(parent) = s.grants.get(j).cloned() else {
        return false;
    };
    match s.grants.get_mut(i) {
        Some(child) => {
            f(child, &parent);
            true
        }
        None => false,
    }
}

/// Widen the scope of one child link beyond its parent.
pub fn widen(mut b: CaseBody, which: usize, how: u8) -> CaseBody {
    with_link(&mut b, which, |c, p| {
        widen_scope(&mut c.scope, &p.scope, how)
    });
    b
}

/// Drop the parent's conjuncts from one child link's condition and filter.
pub fn drop_conjuncts(mut b: CaseBody, which: usize) -> CaseBody {
    with_link(&mut b, which, |c, _| {
        c.scope.condition = Cond::Always;
        c.scope.filter = Filter::Any;
    });
    b
}

/// Make one child link's issuer differ from its parent's grantee.
pub fn break_issuer(mut b: CaseBody, which: usize) -> CaseBody {
    with_link(&mut b, which, |c, p| {
        c.issuer = if p.grantee == "did:c" {
            "did:b".into()
        } else {
            "did:c".into()
        };
    });
    b
}

/// Record a revocation of `gid` at node time `tr`.
pub fn revoke(mut b: CaseBody, gid: &str, tr: Time) -> CaseBody {
    if let Some(s) = state_mut(&mut b) {
        s.revoked.push((gid.to_string(), tr));
    }
    b
}

/// Append rules to the policy (a superset of it).
pub fn policy_superset(mut b: CaseBody, extra: &[Rule]) -> CaseBody {
    if let Some(p) = policy_mut(&mut b) {
        p.extend(extra.iter().enumerate().map(|(i, r)| Rule {
            id: format!("x{i}"),
            ..r.clone()
        }));
    }
    b
}

/// Flip the custody the envelope is sealed to.
pub fn flip_sealed_to(mut b: CaseBody) -> CaseBody {
    if let Some(m) = message_mut(&mut b) {
        m.sealed_to = match m.sealed_to {
            Custody::Node => Custody::Owner,
            Custody::Owner => Custody::Node,
        };
    }
    b
}

/// The same envelope (sender and receiver custody) with different plaintext.
pub fn same_sender(mut b: CaseBody, salt: u8) -> CaseBody {
    if let Some(m) = message_mut(&mut b) {
        m.author = ["did:a", "did:b", "did:c", "did:o"]
            .into_iter()
            .map(str::to_string)
            .find(|v| *v != m.author)
            .unwrap_or_default();
        m.protocol = if m.protocol == "P0" {
            "P1".into()
        } else {
            "P0".into()
        };
        m.action = match salt % 3 {
            0 => Action::Delete,
            1 => Action::Read,
            _ => Action::Create,
        };
        m.path = if salt.is_multiple_of(2) {
            vec!["d".into()]
        } else {
            vec!["a".into(), "b".into()]
        };
        m.grant = None;
        m.parent = None;
        m.recipient = Some("did:b".into());
        m.at = m.at.saturating_add(u64::from(salt));
        m.author_sig_ok = !m.author_sig_ok;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state of a generated case: the authorization generator makes no `accept` cases.
    fn st(b: &CaseBody) -> &State {
        state_of(b).expect("authorization case")
    }
    use crate::generate::Gen;
    use cz_model::{CaseBody, Grant};

    fn with_children() -> CaseBody {
        let g = Gen::new(7);
        (0..2000u64)
            .map(|i| g.case(i).unwrap())
            .find(|b| !child_links(st(b)).is_empty() && message_of(b).is_some())
            .expect("a case with a child link")
    }

    fn grants_except(b: &CaseBody, i: usize) -> Vec<Grant> {
        let mut v = st(b).grants.clone();
        v.remove(i);
        v
    }

    fn changed_child(a: &CaseBody, b: &CaseBody) -> usize {
        let ga = &st(a).grants;
        let gb = &st(b).grants;
        let diff: Vec<usize> = (0..ga.len()).filter(|&i| ga[i] != gb[i]).collect();
        assert_eq!(diff.len(), 1, "exactly one grant changes");
        diff[0]
    }

    #[test]
    fn widen_changes_one_child_scope_only() {
        let b = with_children();
        let mut changed = 0;
        for how in 0..6 {
            let w = widen(b.clone(), 0, how);
            assert_eq!(message_of(&b), message_of(&w));
            if w == b {
                continue; // already that wide
            }
            changed += 1;
            let i = changed_child(&b, &w);
            assert_eq!(grants_except(&b, i), grants_except(&w, i));
            let (gb, gw) = (&st(&b).grants[i], &st(&w).grants[i]);
            assert_eq!(
                Grant {
                    scope: gb.scope.clone(),
                    ..gw.clone()
                },
                *gb,
                "only the scope changes"
            );
        }
        assert!(changed >= 3);
    }

    #[test]
    fn drop_conjuncts_changes_condition_and_filter_only() {
        let b = with_children();
        let d = drop_conjuncts(b.clone(), 0);
        let i = (0..st(&b).grants.len()).find(|&i| st(&b).grants[i] != st(&d).grants[i]);
        if let Some(i) = i {
            let (gb, gd) = (&st(&b).grants[i], &st(&d).grants[i]);
            assert_eq!(gd.scope.condition, Cond::Always);
            assert_eq!(gd.scope.filter, Filter::Any);
            let mut back = gd.clone();
            back.scope.condition = gb.scope.condition.clone();
            back.scope.filter = gb.scope.filter.clone();
            assert_eq!(back, *gb);
        }
    }

    #[test]
    fn break_issuer_changes_issuer_only() {
        let b = with_children();
        let x = break_issuer(b.clone(), 0);
        let i = changed_child(&b, &x);
        let (gb, gx) = (&st(&b).grants[i], &st(&x).grants[i]);
        assert_ne!(gb.issuer, gx.issuer);
        assert_eq!(
            Grant {
                issuer: gb.issuer.clone(),
                ..gx.clone()
            },
            *gb
        );
    }

    #[test]
    fn revoke_appends_one_entry() {
        let b = with_children();
        let r = revoke(b.clone(), "g0", 5);
        let mut s = st(&r).clone();
        assert_eq!(s.revoked.pop(), Some(("g0".to_string(), 5)));
        assert_eq!(s, *st(&b));
    }

    #[test]
    fn superset_keeps_policy_prefix() {
        let b = with_children();
        let extra = [Rule {
            id: "e".into(),
            stage: cz_model::Stage::Admission,
            deny: Cond::Always,
        }];
        let s = policy_superset(b.clone(), &extra);
        match (&b, &s) {
            (CaseBody::Decide { policy: p, .. }, CaseBody::Decide { policy: q, .. })
            | (CaseBody::Route { policy: p, .. }, CaseBody::Route { policy: q, .. }) => {
                assert_eq!(q.len(), p.len() + 1);
                assert_eq!(&q[..p.len()], &p[..]);
            }
            _ => unreachable!(),
        }
        assert_eq!(st(&b), st(&s));
    }

    #[test]
    fn flip_sealed_to_changes_custody_only() {
        let b = with_children();
        let f = flip_sealed_to(b.clone());
        let (mb, mf) = (message_of(&b).unwrap(), message_of(&f).unwrap());
        assert_ne!(mb.sealed_to, mf.sealed_to);
        assert_eq!(
            Message {
                sealed_to: mb.sealed_to,
                ..mf.clone()
            },
            *mb
        );
        assert_eq!(flip_sealed_to(f), b);
    }

    #[test]
    fn same_sender_keeps_envelope() {
        let b = with_children();
        let s = same_sender(b.clone(), 1);
        let (mb, ms) = (message_of(&b).unwrap(), message_of(&s).unwrap());
        assert_eq!((&mb.sender, mb.sealed_to), (&ms.sender, ms.sealed_to));
        assert_ne!(mb, ms);
        assert_eq!(st(&b), st(&s));
    }
}
