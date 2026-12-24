//! TSP routes in the owner's DID document (design D7): one service of the Credenza-defined type
//! `CredenzaTSPRoute`,
//!
//! ```json
//! {"id": "<did>#tsp-route", "type": "CredenzaTSPRoute",
//!  "serviceEndpoint": {"route": ["did:web:relay.example"]}}
//! ```
//!
//! whose `route` lists the intermediaries (the relay's node VID) for nested and routed messages.
//! `cz-tsp` maps it to `tsp_sdk` routes; a relay accepts routed traffic for an owner only while the
//! owner's current document names its node VID ([`route_names`]).

use alloc::string::String;
use alloc::vec::Vec;
use serde_json::{Value, json};

/// The service type of a Credenza TSP route.
pub const CREDENZA_TSP_ROUTE: &str = "CredenzaTSPRoute";
/// The fragment of the route service's id.
pub const ROUTE_FRAGMENT: &str = "#tsp-route";
/// The refusal rule (stage `envelope`) for routed traffic whose owner's current document no
/// longer names the relay.
pub const ROUTE_NOT_CURRENT: &str = "route-not-current";

fn is_route(s: &Value) -> bool {
    match s.get("type") {
        Some(Value::String(t)) => t == CREDENZA_TSP_ROUTE,
        Some(Value::Array(ts)) => ts.iter().any(|t| t.as_str() == Some(CREDENZA_TSP_ROUTE)),
        _ => false,
    }
}

/// The `CredenzaTSPRoute` service of `did` with intermediaries `route`.
pub fn route_service(did: &str, route: &[&str]) -> Value {
    json!({
        "id": alloc::format!("{did}{ROUTE_FRAGMENT}"),
        "type": CREDENZA_TSP_ROUTE,
        "serviceEndpoint": {"route": route},
    })
}

/// Replace the `CredenzaTSPRoute` services of a document with one for `route`, or remove them
/// (`None`). Other services are kept; an empty `service` array is removed.
pub(crate) fn set_route(state: &mut Value, did: &str, route: Option<&[&str]>) {
    let Value::Object(doc) = state else { return };
    let mut services: Vec<Value> = match doc.remove("service") {
        Some(Value::Array(a)) => a.into_iter().filter(|s| !is_route(s)).collect(),
        Some(other) => alloc::vec![other],
        None => Vec::new(),
    };
    if let Some(r) = route {
        services.push(route_service(did, r));
    }
    if !services.is_empty() {
        doc.insert(String::from("service"), Value::Array(services));
    }
}

/// The intermediaries of the document's first well-formed `CredenzaTSPRoute` service (an array of
/// DID strings); `None` when there is none.
// @tg: implements:: [[openspec:identity-resolution#Routes are published in the owner document]] {note: "reading the route"}
pub fn route_of(document: &Value) -> Option<Vec<String>> {
    let services = match document.get("service")? {
        Value::Array(a) => a.iter().collect::<Vec<_>>(),
        s @ Value::Object(_) => alloc::vec![s],
        _ => return None,
    };
    services.into_iter().filter(|s| is_route(s)).find_map(|s| {
        s.get("serviceEndpoint")?
            .get("route")?
            .as_array()?
            .iter()
            .map(|v| v.as_str().map(String::from))
            .collect::<Option<Vec<_>>>()
            .filter(|r| !r.is_empty())
    })
}

/// Whether the document's route names `node_vid` as an intermediary: what a relay checks, against
/// the owner's current document, before it accepts routed traffic for that owner.
pub fn route_names(document: &Value, node_vid: &str) -> bool {
    route_of(document).is_some_and(|r| r.iter().any(|v| v == node_vid))
}
