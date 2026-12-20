//! Author binding (Lean `Credenza.Authz.Relay`, adr:0019).

use crate::chain::{conds_ok, ctx_of, links_ok, resolve, revoked_by, view_of};
use crate::scope::{covers, in_window};
use cz_model::{Action, Grant, GrantKind, Message, State};

/// `relayChainOk`: chain validity for forwarding (leaf grantee is the sender, `process` in scope).
pub fn relay_chain_ok(s: &State, m: &Message, c: &[&Grant]) -> bool {
    links_ok(s, m.at, c)
        && conds_ok(s, &ctx_of(m), &view_of(m), c)
        && match c.first() {
            Some(l) => {
                l.grantee == m.sender
                    && covers(&l.scope, &m.protocol, &m.path)
                    && l.scope.actions.contains(&Action::Process)
            }
            None => false,
        }
}

/// `ownerDelegationRelayB`.
pub fn owner_delegation_relay(s: &State, m: &Message) -> bool {
    s.grants.iter().any(|g| {
        g.grantee == m.sender
            && match resolve(s, &g.id) {
                Some(c) => relay_chain_ok(s, m, &c),
                None => false,
            }
    })
}

/// `authorRelayGrantOk`: the single-link relay-grant rule.
// @tg: implements:: [[openspec:authorization-model#Relay grants are single-link]]
pub fn author_relay_grant_ok(s: &State, m: &Message, g: &Grant) -> bool {
    g.kind == GrantKind::Relay
        && g.issuer == m.author
        && g.grantee == m.sender
        && g.parent.is_none()
        && g.scope.depth == 0
        && g.scope.actions.contains(&Action::Process)
        && covers(&g.scope, &m.protocol, &m.path)
        && g.proof_ok
        && in_window(&g.scope.window, m.at)
        && !revoked_by(s, &g.id, m.at)
}

/// `authorRelayGrantB`.
pub fn author_relay_grant(s: &State, m: &Message) -> bool {
    s.grants.iter().any(|g| author_relay_grant_ok(s, m, g))
}

/// `relayOkB`: the author is the sender, or the sender holds an owner delegation with `process`,
/// or a relay grant from the author.
// @tg: implements:: [[openspec:authorization-model#Author bound to sender]]
pub fn relay_ok(s: &State, m: &Message) -> bool {
    m.author == m.sender || owner_delegation_relay(s, m) || author_relay_grant(s, m)
}
