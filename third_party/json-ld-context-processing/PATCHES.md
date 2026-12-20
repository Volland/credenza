# json-ld-context-processing 0.21.4, patched for Credenza

A copy of the crates.io package `json-ld-context-processing` 0.21.4
(https://github.com/timothee-haudebourg/json-ld, path `crates/context-processing`, commit
`17854d02835dcac70f6e9b40f028e1b61e6ae8fd`), used through `[patch.crates-io]` in the workspace
`Cargo.toml` and in `fuzz/Cargo.toml` (m0-bindings; `json-ld` 0.21.4 depends on it).

**Why.** `Process::process_with` and `Process::process` pass `warning::Print` as the warning
handler, and `json-ld-expansion` calls `process_with` for every embedded context: each warning
(`keyword-like value`, `malformed IRI`, …) is written to stderr with `eprintln!`, including
fragments of the document. Credenza is a library embedded in mobile and desktop apps, where stderr
can reach device logs; it must print nothing.

**Change.** Both call sites pass `()`, the handler that drops warnings (`process_full` with an
explicit handler is unchanged). `src/lib.rs` starts with `#![allow(warnings)]`, as in the other
vendored crates. The licence files are copied from `third_party/xsd-types` (same MIT/Apache-2.0
terms; the package ships none). No other change. Checked by `crates/cz-jsonld/tests/quiet.rs`.

**Upstream.** The fix upstream would be for `process_with` to take the handler from its caller, or to
default to `()`; a draft is for the owner to submit.

```diff
--- a/src/lib.rs	2006-07-24 03:21:28.000000000 +0200
+++ b/src/lib.rs	2026-12-20 22:51:53.909004959 +0100
@@ -1,4 +1,5 @@
 //! JSON-LD context processing types and algorithms.
+#![allow(warnings)] // Credenza: vendored code, see PATCHES.md
 use algorithm::{Action, RejectVocab};
 pub use json_ld_core::{warning, Context, ProcessingMode};
 use json_ld_core::{ExtractContextError, LoadError, Loader};
@@ -190,7 +191,7 @@
 			loader,
 			base_url,
 			options,
-			warning::Print,
+			(), // Credenza: no stderr output, see PATCHES.md
 		)
 		.await
 	}
@@ -217,7 +218,7 @@
 			loader,
 			base_url,
 			Options::default(),
-			warning::Print,
+			(), // Credenza: no stderr output, see PATCHES.md
 		)
 		.await
 	}
```
