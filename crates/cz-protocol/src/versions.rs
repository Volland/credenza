//! Versions (protocol-definitions "New versions apply to new messages only", design D4, D8): an
//! install either names a new URI or supersedes that URI's current version, which it then retires
//! for new writes; a custody downgrade needs the owner's explicit `allowCustodyChange`; system
//! protocols are never superseded.

use std::collections::BTreeSet;

use cz_model::Custody;

use crate::compile::Compiled;
use crate::error::{ProtocolError, child, invalid};
use crate::system::is_system_hash;

/// The URI scheme reserved for the built-in system protocols.
pub const SYSTEM_SCHEME: &str = "credenza:";

/// The pointer of a type's member `key`.
fn type_pointer(path: &[String], key: &str) -> String {
    let mut p = String::from("/structure");
    for seg in path {
        p = child(&p, seg);
    }
    child(&p, key)
}

/// Checks a compiled document against the installed versions (`installed`: every installed
/// version, system protocols included; `retired`: the hashes a newer version superseded).
///
/// # Errors
///
/// `InvalidProtocol` with reason `custody-downgrade` for an owner→node move the install does not
/// allow, and otherwise a reason naming the version conflict.
// @tg: implements:: [[openspec:protocol-definitions#New versions apply to new messages only]]
// @tg: implements:: [[openspec:protocol-definitions#Custody is declared per type]] {note: "custody-downgrade"}
// @tg: implements:: [[openspec:protocol-definitions#System protocols are built in]] {note: "no override"}
pub fn check_install(
    new: &Compiled,
    installed: &[&Compiled],
    retired: &BTreeSet<String>,
) -> Result<(), ProtocolError> {
    if new.uri.starts_with(SYSTEM_SCHEME) {
        return Err(invalid(
            "/uri",
            "credenza: URIs are reserved for the system protocols",
        ));
    }
    if installed.iter().any(|c| c.hash == new.hash) {
        return Err(invalid(
            "",
            format!("protocol {} is already installed", new.hash),
        ));
    }
    let Some(old_hash) = &new.supersedes else {
        if installed
            .iter()
            .any(|c| c.uri == new.uri && !retired.contains(&c.hash))
        {
            return Err(invalid(
                "/supersedes",
                format!(
                    "{} is installed; a new version must supersede its current version",
                    new.uri
                ),
            ));
        }
        return Ok(());
    };
    if is_system_hash(old_hash) {
        return Err(invalid(
            "/supersedes",
            "system protocols cannot be superseded",
        ));
    }
    let Some(old) = installed.iter().find(|c| c.hash == *old_hash) else {
        return Err(invalid(
            "/supersedes",
            format!("supersedes {old_hash}, which is not installed"),
        ));
    };
    if retired.contains(old_hash) {
        return Err(invalid(
            "/supersedes",
            format!("{old_hash} is already superseded"),
        ));
    }
    if old.uri != new.uri {
        return Err(invalid(
            "/supersedes",
            format!("{old_hash} is a version of {}, not {}", old.uri, new.uri),
        ));
    }
    for (path, spec) in &new.types {
        let downgrade = spec.custody == Custody::Node
            && old
                .types
                .get(path)
                .is_some_and(|o| o.custody == Custody::Owner);
        if downgrade && !new.allow_custody_change.contains(path) {
            return Err(invalid(type_pointer(path, "custody"), "custody-downgrade"));
        }
    }
    Ok(())
}
