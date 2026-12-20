# xsd-types 0.9.6, patched for Credenza

A copy of the crates.io package `xsd-types` 0.9.6 (https://github.com/timothee-haudebourg/xsd-types),
used through `[patch.crates-io]` in the workspace `Cargo.toml` (m0-pinned-jsonld; `json-ld` 0.21.4
depends on it through `json-ld-serialization` and `linked-data`).

**Why.** `xsd-types` depends on `chrono` with default features, which include `clock`.
Credenza's core crates must not depend on system-clock APIs (build-toolchain: Core crates are
portable and effect-free), and `scripts/feature-check` forbids `chrono/clock`. The clock serves
only `DateTime::now`, `DateTime::now_ms`, `DateTimeStamp::now` and `DateTimeStamp::now_ms`, which
`json-ld` never calls.

**Change.** `chrono` with `default-features = false, features = ["alloc", "std"]`; the four `now`
constructors are removed. The published package's `target/regular-grammar/` (the `regular-grammar` proc macro's automaton cache) is not copied: the macro regenerates it on the first build, and the crate's `.gitignore` keeps it out of git.
`src/lib.rs` starts with `#![allow(warnings)]`: cargo treats a patched path dependency as local and would print upstream's lint warnings in every Credenza build. No other change.

**Leaving the fork.** Remove it, and its `[patch.crates-io]` lines, when an upstream release puts
the clock behind a feature; a draft issue is in
`openspec/changes/archive/2026-12-20-m0-pinned-jsonld/upstream/xsd-types-clock.md`.

## Diff against the crates.io package

```diff
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -38,6 +38,8 @@
 
 [dependencies.chrono]
 version = "0.4.26"
+default-features = false
+features = ["alloc", "std"]
 
 [dependencies.iref]
 version = "3.1"
--- a/src/value/date_time/date_time_stamp.rs
+++ b/src/value/date_time/date_time_stamp.rs
@@ -26,21 +26,6 @@
 		Self { date_time, offset }
 	}
 
-	/// Returns a `DateTimeStamp` which corresponds to the current time and
-	/// date.
-	pub fn now() -> Self {
-		Utc::now().into()
-	}
-
-	/// Returns a `DateTimeStamp` which corresponds to the current time and
-	/// date, with millisecond precision (at most).
-	pub fn now_ms() -> Self {
-		let now = Utc::now();
-		let ms = now.timestamp_subsec_millis();
-		let ns = ms * 1_000_000;
-		now.with_nanosecond(ns).unwrap_or(now).into()
-	}
-
 	pub fn into_string(self) -> String {
 		self.to_string()
 	}
--- a/src/value/date_time/mod.rs
+++ b/src/value/date_time/mod.rs
@@ -42,19 +42,7 @@
 		Self { date_time, offset }
 	}
 
-	/// Returns a `DateTime` which corresponds to the current time and date.
-	pub fn now() -> Self {
-		Utc::now().into()
-	}
 
-	/// Returns a `DateTime` which corresponds to the current time and date,
-	/// with millisecond precision (at most).
-	pub fn now_ms() -> Self {
-		let now = Utc::now();
-		let ms = now.timestamp_subsec_millis();
-		let ns = ms * 1_000_000;
-		now.with_nanosecond(ns).unwrap_or(now).into()
-	}
 
 	pub fn into_string(self) -> String {
 		self.to_string()
--- a/src/lib.rs
+++ b/src/lib.rs
@@
+#![allow(warnings)] // Credenza: vendored code, see PATCHES.md
```
