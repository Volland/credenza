# linked-data 0.1.2, patched for Credenza

A copy of the crates.io package `linked-data` 0.1.2 (https://github.com/spruceid/linked-data-rs, tag
`v0.1.2`, commit `a497d69e84325dd1ec2374057c09c937d440ec03`), used through `[patch.crates-io]` in the
workspace `Cargo.toml` (m0-pinned-jsonld; `json-ld` 0.21.4 depends on it).

**Why.** `linked-data` uses `im` 15 (MPL-2.0+, with `bitmaps` and `sized-chunks`), and Credenza's
`cargo deny` allowlist admits only licences compatible with MIT OR Apache-2.0. `im` serves only the
`visited` sets of `DatasetView` and `DatasetGraphView`, which `json-ld` expansion never uses.

**Change.** `im::HashSet` → `std::collections::HashSet` in those two files (`insert` returns `bool`
instead of the replaced value, so `.is_none()` is dropped); the `im` dependency is removed. Cloning a
std set is O(n) where `im`'s was O(1): only those unused views are affected. `src/lib.rs` starts with `#![allow(warnings)]`: cargo treats a patched path dependency as local and would print upstream's lint warnings in every Credenza build. No other change.

**Licence.** `Cargo.toml` declares MIT/Apache-2.0; upstream publishes no licence files, so the
standard texts are included here (copied from `xsd-types`, which has the same licence pair).

**Leaving the fork.** Remove it, and its `[patch.crates-io]` lines, when an upstream release drops
`im` or makes it optional; a draft issue is in
`openspec/changes/archive/2026-12-20-m0-pinned-jsonld/upstream/linked-data-im.md`.

## Diff against the crates.io package

```diff
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -37,9 +37,6 @@
 [dependencies.educe]
 version = "0.4.22"
 
-[dependencies.im]
-version = "15.1.0"
-
 [dependencies.iref]
 version = "3.0"
 
--- a/src/impl/rdf_types/dataset_graph_view.rs
+++ b/src/impl/rdf_types/dataset_graph_view.rs
@@ -18,7 +18,7 @@
 	where
 		S: SubjectVisitor<I, V>,
 	{
-		let mut visited = im::HashSet::new();
+		let mut visited = std::collections::HashSet::new();
 		visited.insert(self.resource);
 
 		Subject::new(self.dataset, self.graph, self.resource, &visited, true)
@@ -32,7 +32,7 @@
 	graph: Option<&'d D::Resource>,
 	subject: &'d D::Resource,
 	predicate: &'d D::Resource,
-	visited: &'v im::HashSet<&'d D::Resource>,
+	visited: &'v std::collections::HashSet<&'d D::Resource>,
 }
 
 impl<'d, 'v, I: Interpretation, V: Vocabulary, D> LinkedDataPredicateObjects<I, V>
@@ -79,7 +79,7 @@
 	dataset: &'d D,
 	graph: Option<&'d D::Resource>,
 	object: &'d D::Resource,
-	visited: &'v im::HashSet<&'d D::Resource>,
+	visited: &'v std::collections::HashSet<&'d D::Resource>,
 }
 
 impl<'d, 'v, I: Interpretation, V: Vocabulary, D> LinkedDataSubject<I, V> for Object<'d, 'v, D>
@@ -93,7 +93,7 @@
 	{
 		let subject = self.object;
 		let mut visited = self.visited.clone();
-		let visit_predicates = visited.insert(subject).is_none();
+		let visit_predicates = visited.insert(subject);
 
 		Subject::new(
 			self.dataset,
@@ -112,7 +112,7 @@
 	dataset: &'d D,
 	graph: Option<&'d D::Resource>,
 	subject: &'d D::Resource,
-	visited: &'v im::HashSet<&'d D::Resource>,
+	visited: &'v std::collections::HashSet<&'d D::Resource>,
 	visit_predicates: bool,
 }
 
@@ -121,7 +121,7 @@
 		dataset: &'d D,
 		graph: Option<&'d D::Resource>,
 		subject: &'d D::Resource,
-		visited: &'v im::HashSet<&'d D::Resource>,
+		visited: &'v std::collections::HashSet<&'d D::Resource>,
 		visit_predicates: bool,
 	) -> Self {
 		Self {
--- a/src/impl/rdf_types/dataset_view.rs
+++ b/src/impl/rdf_types/dataset_view.rs
@@ -22,8 +22,8 @@
 	where
 		S: GraphVisitor<I, V>,
 	{
-		let mut visited_subjects = im::HashSet::new();
-		let mut visited_graphs = im::HashSet::new();
+		let mut visited_subjects = std::collections::HashSet::new();
+		let mut visited_graphs = std::collections::HashSet::new();
 		if let Some(g) = self.graph {
 			visited_graphs.insert(g);
 		}
@@ -63,8 +63,8 @@
 	graph: Option<&'d D::Resource>,
 	subject: &'d D::Resource,
 	predicate: &'d D::Resource,
-	visited_subjects: &'v im::HashSet<&'d D::Resource>,
-	visited_graphs: &'v im::HashSet<&'d D::Resource>,
+	visited_subjects: &'v std::collections::HashSet<&'d D::Resource>,
+	visited_graphs: &'v std::collections::HashSet<&'d D::Resource>,
 }
 
 impl<'d, 'v, I: Interpretation, V: Vocabulary, D> LinkedDataPredicateObjects<I, V>
@@ -114,8 +114,8 @@
 	dataset: &'a D,
 	graph: Option<&'a D::Resource>,
 	object: &'a D::Resource,
-	visited_subjects: &'v im::HashSet<&'a D::Resource>,
-	visited_graphs: &'v im::HashSet<&'a D::Resource>,
+	visited_subjects: &'v std::collections::HashSet<&'a D::Resource>,
+	visited_graphs: &'v std::collections::HashSet<&'a D::Resource>,
 }
 
 impl<'a, 'v, I: Interpretation, V: Vocabulary, D> LinkedDataSubject<I, V> for Object<'a, 'v, D>
@@ -132,7 +132,7 @@
 		let subject = self.object;
 
 		let mut visited_subjects = self.visited_subjects.clone();
-		let visit_predicates = visited_subjects.insert(subject).is_none();
+		let visit_predicates = visited_subjects.insert(subject);
 
 		Subject::new(
 			self.dataset,
@@ -152,8 +152,8 @@
 	dataset: &'a D,
 	graph: Option<&'a D::Resource>,
 	subject: &'a D::Resource,
-	visited_subjects: &'v im::HashSet<&'a D::Resource>,
-	visited_graphs: &'v im::HashSet<&'a D::Resource>,
+	visited_subjects: &'v std::collections::HashSet<&'a D::Resource>,
+	visited_graphs: &'v std::collections::HashSet<&'a D::Resource>,
 	visit_predicates: bool,
 }
 
@@ -169,8 +169,8 @@
 		dataset: &'a D,
 		graph: Option<&'a D::Resource>,
 		subject: &'a D::Resource,
-		visited_subjects: &'v im::HashSet<&'a D::Resource>,
-		visited_graphs: &'v im::HashSet<&'a D::Resource>,
+		visited_subjects: &'v std::collections::HashSet<&'a D::Resource>,
+		visited_graphs: &'v std::collections::HashSet<&'a D::Resource>,
 		visit_predicates: bool,
 	) -> Self {
 		Self {
@@ -211,7 +211,7 @@
 
 			if self.dataset.contains_named_graph(self.subject) {
 				let mut visited_graphs = self.visited_graphs.clone();
-				if visited_graphs.insert(self.subject).is_none() {
+				if visited_graphs.insert(self.subject) {
 					visitor.graph(&NamedGraphView {
 						dataset: self.dataset,
 						graph: self.subject,
@@ -274,7 +274,7 @@
 struct NamedGraphView<'a, 'v, D: Dataset> {
 	dataset: &'a D,
 	graph: &'a D::Resource,
-	visited_graphs: &'v im::HashSet<&'a D::Resource>,
+	visited_graphs: &'v std::collections::HashSet<&'a D::Resource>,
 }
 
 impl<'a, 'v, I: Interpretation, V: Vocabulary, D> LinkedDataResource<I, V>
@@ -304,7 +304,7 @@
 	where
 		S: GraphVisitor<I, V>,
 	{
-		let mut visited_subjects = im::HashSet::new();
+		let mut visited_subjects = std::collections::HashSet::new();
 		let mut graph_subjects = Vec::new();
 
 		for subject in self.dataset.subjects() {
--- a/src/lib.rs
+++ b/src/lib.rs
@@
+#![allow(warnings)] // Credenza: vendored code, see PATCHES.md
```
