//! Grant-chain resolution, timestamped revocation and chain validity (Lean `Credenza.Authz.Chain`).

use crate::cond::{eval_cond, filter_matches};
use crate::scope::{covers, in_window, within};
use alloc::vec::Vec;
use cz_model::{Ctx, Grant, GrantKind, Message, State, Time, View};

pub fn ctx_of(m: &Message) -> Ctx {
    Ctx {
        sender: m.sender.clone(),
        author: m.author.clone(),
        protocol: m.protocol.clone(),
        action: m.action,
    }
}

pub fn view_of(m: &Message) -> View {
    View {
        protocol: m.protocol.clone(),
        path: m.path.clone(),
        author: m.author.clone(),
        recipient: m.recipient.clone(),
    }
}

/// `findGrant`: the first grant with this id.
pub fn find_grant<'a>(s: &'a State, gid: &str) -> Option<&'a Grant> {
    s.grants.iter().find(|g| g.id == gid)
}

/// `resolve`: the chain of `gid`, leaf first, following `parent` links with fuel `maxDepth + 1`;
/// `None` on a missing link or when the fuel runs out (a cycle or an over-long chain).
// @tg: implements:: [[openspec:authorization-model#Delegation depth is bounded]]
pub fn resolve<'a>(s: &'a State, gid: &str) -> Option<Vec<&'a Grant>> {
    let mut fuel = s.max_depth.saturating_add(1);
    let mut out = Vec::new();
    let mut cur = gid;
    loop {
        if fuel == 0 {
            return None;
        }
        fuel -= 1;
        let g = find_grant(s, cur)?;
        out.push(g);
        match &g.parent {
            None => return Some(out),
            Some(p) => cur = p,
        }
    }
}

/// `revokedB`: `gid` was revoked at or before `t`.
// @tg: implements:: [[openspec:authorization-model#Revocation cascades]]
pub fn revoked_by(s: &State, gid: &str, t: Time) -> bool {
    s.revoked.iter().any(|(g, tr)| g == gid && *tr <= t)
}

/// `linksOk`: owner root, delegation links with verified proofs, issuer links, attenuation, no
/// revocation at or before `t`, `t` in every window.
// @tg: implements:: [[openspec:authorization-model#Grant chains attenuate]]
pub fn links_ok(s: &State, t: Time, c: &[&Grant]) -> bool {
    let root_ok = match c.last() {
        Some(r) => r.issuer == s.owner,
        None => false,
    };
    root_ok
        && c.iter().all(|g| {
            g.kind == GrantKind::Delegation
                && g.proof_ok
                && !revoked_by(s, &g.id, t)
                && in_window(&g.scope.window, t)
        })
        && c.windows(2).all(|pair| match pair {
            [child, parent] => {
                child.issuer == parent.grantee && within(&child.scope, &parent.scope)
            }
            _ => true,
        })
}

/// `condsOk`: every link's condition holds and every link's filter matches.
// @tg: implements:: [[openspec:authorization-model#Grant conditions and filters restrict]]
pub fn conds_ok(s: &State, x: &Ctx, v: &View, c: &[&Grant]) -> bool {
    c.iter()
        .all(|g| eval_cond(s, x, &g.scope.condition) && filter_matches(v, &g.scope.filter))
}

/// `chainValidB`: the chain authorizes `m` at its node time.
// @tg: implements:: [[openspec:authorization-model#Grant validity is judged at node time]]
pub fn chain_valid(s: &State, m: &Message, c: &[&Grant]) -> bool {
    links_ok(s, m.at, c)
        && conds_ok(s, &ctx_of(m), &view_of(m), c)
        && match c.first() {
            Some(l) => {
                l.grantee == m.author
                    && covers(&l.scope, &m.protocol, &m.path)
                    && l.scope.actions.contains(&m.action)
            }
            None => false,
        }
}
