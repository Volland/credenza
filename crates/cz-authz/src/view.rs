//! The grantee view at query node time `t` (Lean `Credenza.Authz.View`).

use crate::chain::{conds_ok, links_ok, resolve};
use crate::cond::filter_matches;
use crate::scope::{covers, in_window};
use cz_model::{Action, Ctx, Grant, GrantKind, Record, State, Time, View};

pub fn view_of_record(r: &Record) -> View {
    View {
        protocol: r.protocol.clone(),
        path: r.path.clone(),
        author: r.author.clone(),
        recipient: r.recipient.clone(),
    }
}

/// `granteeCtx`: the context a grant's conditions are evaluated in when its grantee reads `r`.
pub fn grantee_ctx(g: &Grant, r: &Record) -> Ctx {
    Ctx {
        sender: g.grantee.clone(),
        author: g.grantee.clone(),
        protocol: r.protocol.clone(),
        action: Action::Read,
    }
}

/// `visible`.
// @tg: implements:: [[openspec:authorization-model#Grantee view is clipped to grant start]]
pub fn visible(s: &State, g: &Grant, r: &Record, t: Time) -> bool {
    let v = view_of_record(r);
    g.kind == GrantKind::Delegation
        && in_window(&g.scope.window, t)
        && g.scope.actions.contains(&Action::Read)
        && covers(&g.scope, &r.protocol, &r.path)
        && filter_matches(&v, &g.scope.filter)
        && (g.scope.history || g.scope.window.start <= r.added_at)
        && match resolve(s, &g.id) {
            Some(c) => links_ok(s, t, &c) && conds_ok(s, &grantee_ctx(g, r), &v, &c),
            None => false,
        }
}
