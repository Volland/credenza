//! One test per hand-written scenario of authorization-model (m0-authz-model task 6.9): the
//! scenario's case from the recorded corpus, run through `cz-authz`, gives exactly the THEN value.
//! The same cases and values are the `#guard`s of `lean/CredenzaTests/Authz/*Test.lean`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

use cz_model::{CaseBody, CaseResult, Decision, Outcome, Stage, Witness, decode_case};

const CORPUS: &str = include_str!("../../../lean/oracle/cases/authorization-model.jsonl");

/// Run the corpus case `id` through the Rust implementation.
fn run(id: &str) -> CaseResult {
    let case = CORPUS
        .lines()
        .filter_map(|l| decode_case(l.as_bytes()).ok())
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no corpus case {id}"));
    match case.body {
        CaseBody::Decide {
            state,
            policy,
            message,
        } => CaseResult::Decision {
            decision: cz_authz::decide(&state, &policy, &message),
            wf: cz_authz::cond::policy_wf(&policy),
        },
        CaseBody::Route {
            host,
            state,
            policy,
            message,
        } => CaseResult::Outcome {
            outcome: cz_authz::route(host, &state, &policy, &message),
        },
        CaseBody::Visible {
            state,
            grant,
            record,
            at,
        } => CaseResult::Visible {
            visible: cz_authz::visible(&state, &grant, &record, at),
        },
        CaseBody::Accept(_)
        | CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => panic!("{id} is not an authorization case"),
    }
}

fn decided(decision: Decision, wf: bool) -> CaseResult {
    CaseResult::Decision { decision, wf }
}

fn refuse(stage: Stage, rule: &str) -> Decision {
    Decision::Refuse {
        stage,
        rule: rule.into(),
    }
}

fn rule_at(path: &[&str], ix: u64) -> Witness {
    Witness::ProtocolAction {
        path: path.iter().map(|s| s.to_string()).collect(),
        ix,
    }
}

fn chain(ids: &[&str]) -> Witness {
    Witness::GrantChain {
        ids: ids.iter().map(|s| s.to_string()).collect(),
    }
}

// @tg: verifies:: [[openspec:authorization-model#Relationship required before admission#Stranger writes to a path anyone may create]]
#[test]
fn stranger_writes_to_a_path_anyone_may_create() {
    assert_eq!(
        run(
            "authorization-model/Relationship required before admission/Stranger writes to a path anyone may create"
        ),
        decided(refuse(Stage::Envelope, "relationship-required"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relationship required before admission#Owner needs no relationship]]
#[test]
fn owner_needs_no_relationship() {
    assert_eq!(
        run(
            "authorization-model/Relationship required before admission/Owner needs no relationship"
        ),
        decided(Decision::Admit { w: Witness::Owner }, true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Envelope rules see only the envelope#Plaintext condition at the envelope]]
#[test]
fn plaintext_condition_at_the_envelope() {
    assert_eq!(
        run(
            "authorization-model/Envelope rules see only the envelope/Plaintext condition at the envelope"
        ),
        decided(refuse(Stage::Envelope, "r"), false)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Envelope rules see only the envelope#Same sender, different plaintext]]
#[test]
fn same_sender_different_plaintext() {
    assert_eq!(
        run(
            "authorization-model/Envelope rules see only the envelope/Same sender, different plaintext"
        ),
        decided(refuse(Stage::Envelope, "blk"), true)
    );
    assert_eq!(
        run(
            "authorization-model/Envelope rules see only the envelope/Same sender, different plaintext#2"
        ),
        decided(refuse(Stage::Envelope, "blk"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Envelope policy is evaluated first#Blocked sender with a valid grant]]
#[test]
fn blocked_sender_with_a_valid_grant() {
    assert_eq!(
        run(
            "authorization-model/Envelope policy is evaluated first/Blocked sender with a valid grant"
        ),
        decided(refuse(Stage::Envelope, "block-1"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Envelope policy is evaluated first#Two denying rules]]
#[test]
fn two_denying_rules() {
    assert_eq!(
        run("authorization-model/Envelope policy is evaluated first/Two denying rules"),
        decided(refuse(Stage::Envelope, "quota"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author signature verified#Forged author]]
#[test]
fn forged_author() {
    assert_eq!(
        run("authorization-model/Author signature verified/Forged author"),
        decided(refuse(Stage::Admission, "author-signature"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author signature verified#Unverified grant in the chain]]
#[test]
fn unverified_grant_in_the_chain() {
    assert_eq!(
        run("authorization-model/Author signature verified/Unverified grant in the chain"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Forwarded message without a relay grant]]
#[test]
fn forwarded_message_without_a_relay_grant() {
    assert_eq!(
        run("authorization-model/Author bound to sender/Forwarded message without a relay grant"),
        decided(refuse(Stage::Admission, "author-binding"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Node forwards under the owner delegation]]
#[test]
fn node_forwards_under_the_owner_delegation() {
    assert_eq!(
        run("authorization-model/Author bound to sender/Node forwards under the owner delegation"),
        decided(
            Decision::Admit {
                w: rule_at(&["post"], 0)
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Agent forwards under the author's relay grant]]
#[test]
fn agent_forwards_under_the_author_s_relay_grant() {
    assert_eq!(
        run(
            "authorization-model/Author bound to sender/Agent forwards under the author's relay grant"
        ),
        decided(
            Decision::Admit {
                w: rule_at(&["post"], 0)
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Relay grant issued by someone else]]
#[test]
fn relay_grant_issued_by_someone_else() {
    assert_eq!(
        run("authorization-model/Author bound to sender/Relay grant issued by someone else"),
        decided(refuse(Stage::Admission, "author-binding"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relay grants are single-link#Relay grant with a parent]]
#[test]
fn relay_grant_with_a_parent() {
    assert_eq!(
        run("authorization-model/Relay grants are single-link/Relay grant with a parent"),
        decided(refuse(Stage::Admission, "author-binding"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relay grants are single-link#Revoked relay grant]]
#[test]
fn revoked_relay_grant() {
    assert_eq!(
        run("authorization-model/Relay grants are single-link/Revoked relay grant"),
        decided(refuse(Stage::Admission, "author-binding"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Unknown protocol or path is refused#Protocol hash of an older version]]
#[test]
fn protocol_hash_of_an_older_version() {
    assert_eq!(
        run(
            "authorization-model/Unknown protocol or path is refused/Protocol hash of an older version"
        ),
        decided(refuse(Stage::Admission, "unknown-protocol"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Unknown protocol or path is refused#Undeclared path]]
#[test]
fn undeclared_path() {
    assert_eq!(
        run("authorization-model/Unknown protocol or path is refused/Undeclared path"),
        decided(refuse(Stage::Admission, "unknown-path"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Protocol action rules match#Reply by the thread's recipient]]
#[test]
fn reply_by_the_thread_s_recipient() {
    assert_eq!(
        run("authorization-model/Protocol action rules match/Reply by the thread's recipient"),
        decided(
            Decision::Admit {
                w: rule_at(&["thread", "reply"], 0)
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Protocol action rules match#Reply by someone else]]
#[test]
fn reply_by_someone_else() {
    assert_eq!(
        run("authorization-model/Protocol action rules match/Reply by someone else"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Admission carries a sound witness#Protocol rule before grant]]
#[test]
fn protocol_rule_before_grant() {
    assert_eq!(
        run("authorization-model/Admission carries a sound witness/Protocol rule before grant"),
        decided(
            Decision::Admit {
                w: rule_at(&["multi"], 2)
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Admission carries a sound witness#No authority]]
#[test]
fn no_authority() {
    assert_eq!(
        run("authorization-model/Admission carries a sound witness/No authority"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Admission carries a sound witness#Relay grant used as authority]]
#[test]
fn relay_grant_used_as_authority() {
    assert_eq!(
        run("authorization-model/Admission carries a sound witness/Relay grant used as authority"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Widened child scope]]
#[test]
fn widened_child_scope() {
    assert_eq!(
        run("authorization-model/Grant chains attenuate/Widened child scope"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Dropped condition]]
#[test]
fn dropped_condition() {
    assert_eq!(
        run("authorization-model/Grant chains attenuate/Dropped condition"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Root not issued by owner]]
#[test]
fn root_not_issued_by_owner() {
    assert_eq!(
        run("authorization-model/Grant chains attenuate/Root not issued by owner"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Broken issuer link]]
#[test]
fn broken_issuer_link() {
    assert_eq!(
        run("authorization-model/Grant chains attenuate/Broken issuer link"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#History widened by a child]]
#[test]
fn history_widened_by_a_child() {
    assert_eq!(
        run("authorization-model/Grant chains attenuate/History widened by a child"),
        CaseResult::Visible { visible: false }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant conditions and filters restrict#Condition not met]]
#[test]
fn condition_not_met() {
    assert_eq!(
        run("authorization-model/Grant conditions and filters restrict/Condition not met"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant conditions and filters restrict#Filter excludes the recipient]]
#[test]
fn filter_excludes_the_recipient() {
    assert_eq!(
        run(
            "authorization-model/Grant conditions and filters restrict/Filter excludes the recipient"
        ),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Delegation depth is bounded#Cyclic parent links]]
#[test]
fn cyclic_parent_links() {
    assert_eq!(
        run("authorization-model/Delegation depth is bounded/Cyclic parent links"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant validity is judged at node time#Expired grant]]
#[test]
fn grant_validity_is_judged_at_node_time_expired_grant() {
    assert_eq!(
        run("authorization-model/Grant validity is judged at node time/Expired grant"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grant validity is judged at node time#Grant not yet valid]]
#[test]
fn grant_not_yet_valid() {
    assert_eq!(
        run("authorization-model/Grant validity is judged at node time/Grant not yet valid"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Revocation cascades#Revoked middle link]]
#[test]
fn revoked_middle_link() {
    assert_eq!(
        run("authorization-model/Revocation cascades/Revoked middle link"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Revocation cascades#Write before revocation]]
#[test]
fn write_before_revocation() {
    assert_eq!(
        run("authorization-model/Revocation cascades/Write before revocation"),
        decided(
            Decision::Admit {
                w: chain(&["g3", "g2", "g1"])
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Policy only restricts#Rule whose condition always holds]]
#[test]
fn rule_whose_condition_always_holds() {
    assert_eq!(
        run("authorization-model/Policy only restricts/Rule whose condition always holds"),
        decided(refuse(Stage::Admission, "no-authority"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Policy only restricts#Added rule refuses an admission]]
#[test]
fn added_rule_refuses_an_admission() {
    assert_eq!(
        run("authorization-model/Policy only restricts/Added rule refuses an admission"),
        decided(refuse(Stage::Admission, "r1"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Refusals name stage and rule#Admission policy refusal]]
#[test]
fn admission_policy_refusal() {
    assert_eq!(
        run("authorization-model/Refusals name stage and rule/Admission policy refusal"),
        decided(refuse(Stage::Admission, "kyc-required"), true)
    );
}

// @tg: verifies:: [[openspec:authorization-model#Refusals name stage and rule#Post-stage rule never refuses]]
#[test]
fn post_stage_rule_never_refuses() {
    assert_eq!(
        run("authorization-model/Refusals name stage and rule/Post-stage rule never refuses"),
        decided(
            Decision::Admit {
                w: rule_at(&["post"], 0)
            },
            true
        )
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relay never projects owner-custody messages#Message sealed to the owner]]
#[test]
fn message_sealed_to_the_owner() {
    assert_eq!(
        run(
            "authorization-model/Relay never projects owner-custody messages/Message sealed to the owner"
        ),
        CaseResult::Outcome {
            outcome: Outcome::ReceiptOnly
        }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relay never projects owner-custody messages#Owner-custody path sealed to the node]]
#[test]
fn owner_custody_path_sealed_to_the_node() {
    assert_eq!(
        run(
            "authorization-model/Relay never projects owner-custody messages/Owner-custody path sealed to the node"
        ),
        CaseResult::Outcome {
            outcome: Outcome::ReceiptOnly
        }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Relay never projects owner-custody messages#Node-custody message at the relay]]
#[test]
fn node_custody_message_at_the_relay() {
    assert_eq!(
        run(
            "authorization-model/Relay never projects owner-custody messages/Node-custody message at the relay"
        ),
        CaseResult::Outcome {
            outcome: Outcome::Projected {
                w: rule_at(&["post"], 0)
            }
        }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Record older than the grant]]
#[test]
fn record_older_than_the_grant() {
    assert_eq!(
        run(
            "authorization-model/Grantee view is clipped to grant start/Record older than the grant"
        ),
        CaseResult::Visible { visible: false }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#History grant]]
#[test]
fn history_grant() {
    assert_eq!(
        run("authorization-model/Grantee view is clipped to grant start/History grant"),
        CaseResult::Visible { visible: true }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Revoked parent]]
#[test]
fn revoked_parent() {
    assert_eq!(
        run("authorization-model/Grantee view is clipped to grant start/Revoked parent"),
        CaseResult::Visible { visible: false }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Expired grant]]
#[test]
fn grantee_view_is_clipped_to_grant_start_expired_grant() {
    assert_eq!(
        run("authorization-model/Grantee view is clipped to grant start/Expired grant"),
        CaseResult::Visible { visible: false }
    );
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Grant without read]]
#[test]
fn grant_without_read() {
    assert_eq!(
        run("authorization-model/Grantee view is clipped to grant start/Grant without read"),
        CaseResult::Visible { visible: false }
    );
}
