//! The owner core classifies records for sync by the custody of their protocol type (m3-sync
//! task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_core::sync::custody_of;
use cz_ingest::{StaticInputs, TypeRules};
use cz_model::{Action, ActionRule, Custody, Who};
use cz_sync::store::RecordFacts;

fn facts(protocol: Option<&str>, path: Option<&str>) -> RecordFacts {
    RecordFacts {
        iri: "urn:cz:record:x".into(),
        protocol: protocol.map(str::to_owned),
        path: path.map(str::to_owned),
    }
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Differential partition safety]] {level: unit}
#[test]
fn custody_follows_the_protocol_type_rule_and_defaults_to_node() {
    let anyone = vec![ActionRule {
        who: Who::Anyone,
        can: vec![Action::Create],
    }];
    let inputs = StaticInputs::builder()
        .type_(
            "P",
            &["diary"],
            anyone.clone(),
            TypeRules::default().custody(Custody::Owner),
        )
        .type_("P", &["note"], anyone, TypeRules::default())
        .build()
        .unwrap();
    assert_eq!(
        custody_of(&inputs, &facts(Some("P"), Some(r#"["diary"]"#))),
        Custody::Owner
    );
    assert_eq!(
        custody_of(&inputs, &facts(Some("P"), Some(r#"["note"]"#))),
        Custody::Node
    );
    assert_eq!(
        custody_of(&inputs, &facts(Some("P"), Some(r#"["other"]"#))),
        Custody::Node
    );
    assert_eq!(custody_of(&inputs, &facts(None, None)), Custody::Node);
    assert_eq!(
        custody_of(&inputs, &facts(Some("P"), Some("not json"))),
        Custody::Node
    );
}
