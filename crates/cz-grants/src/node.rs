//! The node delegation (grant-lifecycle "Node delegation is a grant", design D13): the relay's
//! authority over an owner's data is an ordinary delegation grant from the owner to the node VID,
//! one per `custody: node` protocol, with actions `read` and `process`.

use cz_authz::chain::{links_ok, resolve};
use cz_authz::scope::covers;
use cz_model::{Action, GrantKind, State, Time};

use crate::credential::{CredentialSubject, GRANT_TYPES, GrantCredential, GrantScope};
use crate::{CREDENTIALS_V2, GRANTS_CONTEXT};

/// The unsigned delegation grants from `owner` to `node` for each of `protocols` (hash form), the
/// whole protocol, actions `read` and `process`, from `valid_from` on.
// @tg: implements:: [[openspec:grant-lifecycle#Node delegation is a grant]]
pub fn node_delegations(
    owner: &str,
    node: &str,
    protocols: &[&str],
    valid_from: &str,
) -> Vec<GrantCredential> {
    protocols
        .iter()
        .map(|p| GrantCredential {
            context: vec![CREDENTIALS_V2.into(), GRANTS_CONTEXT.into()],
            types: GRANT_TYPES.iter().map(|s| (*s).to_string()).collect(),
            issuer: owner.to_string(),
            subject: CredentialSubject {
                id: node.to_string(),
            },
            kind: GrantKind::Delegation,
            parent: None,
            scope: GrantScope {
                protocol: (*p).to_string(),
                protocol_path: Vec::new(),
                actions: vec![Action::Read, Action::Process],
                filter: None,
                valid_from: valid_from.to_string(),
                valid_until: None,
                conditions: None,
                may_delegate: None,
                history: Some(true),
            },
            proof: None,
        })
        .collect()
}

/// Whether `node` holds, at node time `t`, any valid delegation chain from the owner: what the
/// owner-relay sync gate (`gateOpen`) asks before it serves a pull or merges a change set.
// @tg: implements:: [[openspec:owner-sync#Revoked node delegation stops sync]] {note: "gate"}
pub fn node_delegation_valid(s: &State, node: &str, t: Time) -> bool {
    s.grants.iter().any(|g| {
        g.grantee == node
            && g.kind == GrantKind::Delegation
            && resolve(s, &g.id).is_some_and(|c| links_ok(s, t, &c))
    })
}

/// Whether `node` holds, at node time `t`, a valid delegation chain covering `protocol`/`path`
/// with `read` and `process`: what a relay needs to project a `custody: node` message.
pub fn node_may_process(s: &State, node: &str, protocol: &str, path: &[String], t: Time) -> bool {
    s.grants.iter().any(|g| {
        g.grantee == node
            && g.kind == GrantKind::Delegation
            && covers(&g.scope, protocol, path)
            && g.scope.actions.contains(&Action::Read)
            && g.scope.actions.contains(&Action::Process)
            && resolve(s, &g.id).is_some_and(|c| links_ok(s, t, &c))
    })
}
