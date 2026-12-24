//! DID methods by role (m2-tsp-identity design D1): owners on `did:webvh`, nodes on `did:web` or
//! `did:webvh` on the relay's configured domain, agents and pairwise VIDs on `did:peer:2`. The
//! check runs wherever a VID takes a role: at onboarding, at relationship formation and when the
//! resolver is asked for a party in a role.

use crate::{IdentityError, WebDid, WebvhDid, peer};
use alloc::string::String;

/// The role a VID plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The owner of a store.
    Owner,
    /// A relay's node VID.
    Node,
    /// An agent acting for an owner (an app, the MCP server).
    Agent,
    /// A pairwise identifier of one relationship.
    Pairwise,
}

impl Role {
    /// The role's name in errors: `owner`, `node`, `agent` or `pairwise`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Node => "node",
            Role::Agent => "agent",
            Role::Pairwise => "pairwise",
        }
    }

    /// Whether `method` is allowed in this role.
    pub const fn allows(&self, method: DidMethod) -> bool {
        matches!(
            (self, method),
            (Role::Owner, DidMethod::Webvh)
                | (Role::Node, DidMethod::Web | DidMethod::Webvh)
                | (Role::Agent | Role::Pairwise, DidMethod::Peer2)
        )
    }
}

/// The DID methods Credenza resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DidMethod {
    /// `did:webvh` (standard 1.0 or the composite extension), resolved over HTTPS.
    Webvh,
    /// `did:web`, resolved over HTTPS.
    Web,
    /// `did:peer:2`, resolved locally from the identifier.
    Peer2,
}

/// The method name of `did` as it appears in [`IdentityError::UnsupportedDidMethod`]: the
/// segment after `did:` (`"key"`, `"webvh"`), with the numalgo for `did:peer` (`"peer:0"`).
pub fn method_name(did: &str) -> String {
    let rest = did.strip_prefix("did:").unwrap_or(did);
    let mut parts = rest.splitn(3, ':');
    let name = parts.next().unwrap_or_default();
    if name == "peer" {
        let numalgo: String = rest
            .strip_prefix("peer:")
            .unwrap_or_default()
            .chars()
            .take(1)
            .collect();
        return alloc::format!("peer:{numalgo}");
    }
    String::from(name)
}

/// The method of `did` when it is one Credenza resolves, its syntax checked; `None` for any other
/// method. A malformed DID of a known method is `DidInvalid`.
pub fn did_method(did: &str) -> Result<Option<DidMethod>, IdentityError> {
    if did.starts_with("did:webvh:") {
        WebvhDid::parse(did)?;
        Ok(Some(DidMethod::Webvh))
    } else if did.starts_with("did:web:") {
        WebDid::parse(did)?;
        Ok(Some(DidMethod::Web))
    } else if did.starts_with("did:peer:2") {
        peer::peer_document(did)?;
        Ok(Some(DidMethod::Peer2))
    } else {
        Ok(None)
    }
}

/// The method of `did`, if it is allowed in `role`; otherwise `UnsupportedDidMethod { method,
/// role }`.
// @tg: implements:: [[openspec:identity-resolution#DID methods follow the role]]
pub fn check_role(did: &str, role: Role) -> Result<DidMethod, IdentityError> {
    let unsupported = || IdentityError::UnsupportedDidMethod {
        method: method_name(did),
        role: role.as_str(),
    };
    let method = did_method(did)?.ok_or_else(unsupported)?;
    if role.allows(method) {
        Ok(method)
    } else {
        Err(unsupported())
    }
}

/// A node VID for a relay configured for `relay_domain`: `did:web` or `did:webvh` whose host is
/// that domain (ASCII case-insensitive), else `NodeVidOffDomain { domain }` naming the VID's host.
// @tg: implements:: [[openspec:identity-resolution#DID methods follow the role]] {note: "node VIDs on the relay domain"}
pub fn check_node_vid(did: &str, relay_domain: &str) -> Result<DidMethod, IdentityError> {
    let method = check_role(did, Role::Node)?;
    let host = match method {
        DidMethod::Web => String::from(WebDid::parse(did)?.host()),
        DidMethod::Webvh => String::from(WebvhDid::parse(did)?.host()),
        DidMethod::Peer2 => String::new(),
    };
    if host.eq_ignore_ascii_case(relay_domain) {
        Ok(method)
    } else {
        Err(IdentityError::NodeVidOffDomain { domain: host })
    }
}
