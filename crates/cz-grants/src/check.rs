//! Write-time checks (design D10): attenuation with the policy's `maxDepth`, relay-grant shape,
//! request approvals, and the revocation subtree (design D12). Each reuses `cz-authz`, the Rust
//! refinement of the Lean model, so the write-time check and `ChainValid` cannot disagree.

use std::collections::BTreeSet;

use cz_authz::chain::{find_grant, revoked_by};
use cz_authz::cond::{cond_within, filter_within, is_prefix};
use cz_authz::scope::{window_inside, within};
use cz_model::{Action, Grant, GrantKind, Hash, Scope, State, Time};

use crate::refusal::GrantRefusal;

/// The `maxDepth` of the empty policy (design D24).
pub const DEFAULT_MAX_DEPTH: u64 = 3;

/// The first field of `child` that is not within `parent`'s, in the order of `Scope.withinB`;
/// `None` exactly when `cz_authz::scope::within(child, parent)` holds.
pub fn attenuation_failure(child: &Scope, parent: &Scope) -> Option<&'static str> {
    if within(child, parent) {
        return None;
    }
    let field = if child.protocol != parent.protocol {
        "protocol"
    } else if !is_prefix(&parent.path, &child.path) {
        "protocolPath"
    } else if !child.actions.iter().all(|a| parent.actions.contains(a)) {
        "actions"
    } else if !window_inside(&child.window, &parent.window) {
        if child.window.start < parent.window.start {
            "validFrom"
        } else {
            "validUntil"
        }
    } else if child.depth >= parent.depth {
        "mayDelegate"
    } else if child.history && !parent.history {
        "history"
    } else if !cond_within(&child.condition, &parent.condition) {
        "conditions"
    } else if !filter_within(&child.filter, &parent.filter) {
        "filter"
    } else {
        "scope"
    };
    Some(field)
}

/// The shape of a relay grant (grant-lifecycle "Relay grants are issued by authors"): kind
/// `relay`, no `parent`, `mayDelegate` 0 and actions exactly `["process"]`.
///
/// # Errors
///
/// `grant-malformed` naming what is wrong.
// @tg: implements:: [[openspec:grant-lifecycle#Relay grants are issued by authors]]
pub fn relay_shape(g: &Grant) -> Result<(), GrantRefusal> {
    if g.kind != GrantKind::Relay {
        return Err(GrantRefusal::malformed("not a relay grant"));
    }
    if g.parent.is_some() {
        return Err(GrantRefusal::malformed("a relay grant has no parent"));
    }
    if g.scope.depth != 0 {
        return Err(GrantRefusal::malformed("a relay grant has mayDelegate 0"));
    }
    if g.scope.actions != [Action::Process] {
        return Err(GrantRefusal::malformed(
            "a relay grant's actions are exactly [\"process\"]",
        ));
    }
    Ok(())
}

/// The write-time check of a grant against the stored grants `s.grants` (grant-lifecycle
/// "Attenuation is checked when a grant is written"): a relay grant has the relay shape; a
/// delegation chain is rooted at the owner, each issuer is its parent's grantee, each scope is
/// `within` its parent's, and the chain has at most `max_depth + 1` grants (the fuel of the
/// model's `resolve`).
///
/// # Errors
///
/// `grant-malformed` (relay shape), `grant-issuer-mismatch`, `grant-not-attenuated` naming the
/// field (or `parent` when the parent is unknown or not a delegation), `grant-depth-exceeded`.
// @tg: implements:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written]]
pub fn check_write(s: &State, g: &Grant, max_depth: u64) -> Result<(), GrantRefusal> {
    if g.kind == GrantKind::Relay {
        return relay_shape(g);
    }
    let limit = max_depth.saturating_add(1);
    let mut len: u64 = 1;
    let mut cur = g;
    while let Some(pid) = &cur.parent {
        if len >= limit {
            return Err(GrantRefusal::DepthExceeded {
                depth: len,
                max: max_depth,
            });
        }
        let Some(p) = find_grant(s, pid) else {
            return Err(GrantRefusal::NotAttenuated { field: "parent" });
        };
        if p.kind != GrantKind::Delegation {
            return Err(GrantRefusal::NotAttenuated { field: "parent" });
        }
        if cur.issuer != p.grantee {
            return Err(GrantRefusal::IssuerMismatch);
        }
        if let Some(field) = attenuation_failure(&cur.scope, &p.scope) {
            return Err(GrantRefusal::NotAttenuated { field });
        }
        len += 1;
        cur = p;
    }
    if cur.issuer != s.owner {
        return Err(GrantRefusal::IssuerMismatch);
    }
    Ok(())
}

/// Whether an approved grant's scope is equal to or narrower than a request's proposed scope:
/// like `within`, but `mayDelegate` may be equal.
pub fn narrower_failure(issued: &Scope, proposed: &Scope) -> Option<&'static str> {
    let mut relaxed = proposed.clone();
    relaxed.depth = proposed.depth.saturating_add(1);
    attenuation_failure(issued, &relaxed)
}

/// The grant `id` and all its descendants among `grants` (by `parent` links), root first.
pub fn subtree(grants: &[Grant], id: &str) -> Vec<Hash> {
    let mut out: Vec<Hash> = vec![id.to_string()];
    let mut seen: BTreeSet<Hash> = out.iter().cloned().collect();
    let mut i = 0;
    while let Some(cur) = out.get(i).cloned() {
        for g in grants {
            if g.parent.as_deref() == Some(cur.as_str()) && seen.insert(g.id.clone()) {
                out.push(g.id.clone());
            }
        }
        i += 1;
    }
    out
}

/// The revocations of revoking grant `id` at node time `tr` (design D12): `(g, tr)` for `id` and
/// every descendant in `s.grants` not already revoked, root first. Revocation is permanent: a grant
/// revoked earlier keeps its own time.
// @tg: implements:: [[openspec:grant-lifecycle#Revocation is a recorded retraction]]
pub fn revoke(s: &State, id: &str, tr: Time) -> Vec<(Hash, Time)> {
    subtree(&s.grants, id)
        .into_iter()
        .filter(|g| !revoked_by(s, g, Time::MAX))
        .map(|g| (g, tr))
        .collect()
}

/// Whether `who` may revoke grant `id`: the owner, or an issuer of the grant or of an ancestor.
pub fn may_revoke(s: &State, id: &str, who: &str) -> bool {
    if who == s.owner {
        return true;
    }
    let mut cur = find_grant(s, id);
    let mut fuel = s.grants.len();
    while let Some(g) = cur {
        if g.issuer == who {
            return true;
        }
        if fuel == 0 {
            return false;
        }
        fuel -= 1;
        cur = g.parent.as_deref().and_then(|p| find_grant(s, p));
    }
    false
}
