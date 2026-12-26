//! Custody on the relay (protocol-definitions "Custody is declared per type", design D3): a
//! `node`-custody type is projected on the relay only when the owner's node delegation grant
//! covers the protocol and the type's path with `process`; otherwise the relay routes its
//! messages as `owner` custody, keeping only a receipt (M0 `route`).

use cz_authz::scope::{covers, in_window};
use cz_model::{Action, Custody, Grant, GrantKind, Hash, Protocol, Time};

/// Whether the owner's node delegation covers `path` of protocol `hash` with `process` at node
/// time `at`: a verified, unrevoked delegation grant from `owner` to `node`, in its window.
pub fn node_delegation_covers(
    hash: &str,
    path: &[String],
    owner: &str,
    node: &str,
    grants: &[Grant],
    revoked: &[(Hash, Time)],
    at: Time,
) -> bool {
    grants.iter().any(|g| {
        g.kind == GrantKind::Delegation
            && g.issuer == owner
            && g.grantee == node
            && g.parent.is_none()
            && g.proof_ok
            && g.scope.actions.contains(&Action::Process)
            && covers(&g.scope, hash, path)
            && in_window(&g.scope.window, at)
            && !revoked.iter().any(|(id, tr)| *id == g.id && *tr <= at)
    })
}

/// The protocol as a relay routes it: every `node` type the node delegation does not cover
/// becomes `owner`. The system protocols are held by the relay whatever the delegation covers
/// (ADR 0010) and keep their `node` custody.
// @tg: implements:: [[openspec:protocol-definitions#Custody is declared per type]] {note: "relay routing"}
pub fn relay_view(
    p: &Protocol,
    owner: &str,
    node: &str,
    grants: &[Grant],
    revoked: &[(Hash, Time)],
    at: Time,
) -> Protocol {
    let mut out = p.clone();
    if crate::system::is_system_hash(&p.hash) {
        return out;
    }
    for t in &mut out.rules {
        if t.custody == Custody::Node
            && !node_delegation_covers(&p.hash, &t.path, owner, node, grants, revoked, at)
        {
            t.custody = Custody::Owner;
        }
    }
    out
}
