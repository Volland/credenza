# Draft issue: spruceid/linked-data-rs — make `im` optional

_Draft for the maintainer of Credenza to file; not submitted. Once an upstream release lands, remove
`third_party/linked-data` and its `[patch.crates-io]` lines._

**Title:** Make the `im` dependency optional (MPL-2.0 in the json-ld dependency tree)

**Body:**

`linked-data` 0.1.2 depends on `im` 15.1, which is licensed MPL-2.0+ (as are its dependencies
`bitmaps` and `sized-chunks`). Every user of `json-ld` 0.21 inherits it, and projects whose
`cargo deny` licence allowlist is limited to permissive licences have to patch the crate.

`im` serves only the `visited` sets of `DatasetView` and `DatasetGraphView`
(`src/impl/rdf_types/dataset_view.rs`, `dataset_graph_view.rs`). Would you accept either:

1. replacing `im::HashSet` with `std::collections::HashSet` (clone per recursion becomes O(n); the
   sets hold the subjects on the current path, so they stay small), or
2. putting `im` behind a default feature, with the std set otherwise?

We run option 1 as a local patch (a 4-line change plus `insert(..)` returning `bool`); happy to open
a PR for whichever you prefer.

**Context:** a missing licence file. The repository and the crates.io package have no
`LICENSE-*` files although `Cargo.toml` declares MIT/Apache-2.0; adding them would help
downstream redistribution.
