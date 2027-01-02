//! Task 2.1: the pinned tiramemsu holds both archived prerequisites, and a revision without them
//! fails here with a message that names the missing change.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use tiramemsu::{CompositeSigningKey, SignedBundleV2};

// @tg: verifies:: [[openspec:tiramemsu-contract#Pinned tiramemsu commit#Revision without the prerequisites]]
#[test]
fn the_pinned_revision_has_filtered_export_and_composite_bundles() {
    // P1 `add-filtered-export`: a named-graph export reports what its boundary cut off.
    let f = fixture(tiramemsu::Backend::Sqlite);
    let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
    assert!(
        !cs.excluded.is_empty(),
        "P1 add-filtered-export is missing at the pinned revision: no `ChangeSet.excluded` report"
    );
    // P2 `add-signed-bundle-v2`: the `/2` envelope carries `alg`.
    let bundle = f.src.now().bundle(f.g1_a).unwrap();
    let key = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
    let signed = SignedBundleV2::sign(&bundle, &key, 1).unwrap();
    assert_eq!(
        signed.to_json()["signature"]["alg"],
        "Ed25519+ML-DSA-65",
        "P2 add-signed-bundle-v2 is missing at the pinned revision: no composite `/2` envelope"
    );
}
