# pct-str 2.0.0, patched for Credenza

A copy of the crates.io package `pct-str` 2.0.0 (https://github.com/timothee-haudebourg/pct-str,
commit `0de1b5e10b8a706f5173afd6104a74254be4a507`), used through `[patch.crates-io]` in the
workspace `Cargo.toml` and in `fuzz/Cargo.toml` (`iref` 3.2.2, under `json-ld` 0.21.4, depends on it).

**Why.** Nightly fuzzing (run 50773387749, target `jsonld_parse_document`) found a panic on untrusted
input. RFC 3987 lets an IRI percent-encode any byte, so `http://a.example/p%88` is a valid IRI whose
escapes do not decode to UTF-8. `iref` builds `PctStr` values with `new_unchecked` and compares and
hashes IRIs through them; `PctStr`'s `Eq`, `Ord` and `Hash` walked `Chars`, which unwrapped the UTF-8
decoding of the escaped bytes. JSON-LD expansion hashes every node's property IRIs, so one such
key panicked the core.

**Change.**

- `Eq`, `Ord` and `Hash` for `PctStr` and `PctString` (and their mixed comparisons) use the decoded
  bytes. For escapes that decode to UTF-8 this is the same relation as comparing characters (UTF-8
  preserves equality and code point order), so every input that worked before behaves the same;
  escapes that do not decode stay distinct (`p%88` ≠ `p%89`), where mapping them to U+FFFD would
  have merged distinct IRIs.
- `Chars` yields U+FFFD for an invalid sequence instead of panicking. It now serves only `len`,
  `decode` and display.
- `Bytes` reads a `%` not followed by two hex digits as a literal `%` instead of panicking (not
  reachable through `iref`'s grammar, but `new_unchecked` makes no promise).
- `src/lib.rs` starts with `#![allow(warnings)]`, as in the other vendored crates. `Cargo.lock` and
  the registry metadata files are dropped. No other change.

Checked by `crates/cz-jsonld/tests/pct_encoding.rs` (the fuzz input, distinct invalid escapes, equal
valid escapes in either case) and upstream's own tests (10 unit, 7 doc), all passing.

**Upstream.** The fix upstream would be this one in `pct-str` (or `iref` checking escapes before
`new_unchecked`); a draft issue is for the owner to submit.

```diff
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@
+#![allow(warnings)] // Credenza: vendored code, see PATCHES.md
 //! This crate provides two types, [`PctStr`] and [`PctString`], similar to [`str`] and [`String`],
 //! representing percent-encoded strings used in URL, URI, IRI, etc.
 //! You can use them to encode, decode and compare percent-encoded strings.
@@ -123,12 +124,18 @@
 		if let Some(next) = self.0.next().copied() {
 			match next {
 				b'%' => {
-					let a = self.0.next().copied().unwrap();
-					let a = to_digit(a).unwrap();
-					let b = self.0.next().copied().unwrap();
-					let b = to_digit(b).unwrap();
-					let byte = a << 4 | b;
-					Some(byte)
+					// Credenza: no panic on a malformed escape (PctStr::new_unchecked callers
+					// such as iref); it is read as a literal '%'. See PATCHES.md.
+					let mut ahead = self.0.clone();
+					let a = ahead.next().copied().and_then(|a| to_digit(a).ok());
+					let b = ahead.next().copied().and_then(|b| to_digit(b).ok());
+					match (a, b) {
+						(Some(a), Some(b)) => {
+							self.0 = ahead;
+							Some(a << 4 | b)
+						}
+						_ => Some(b'%'),
+					}
 				}
 				_ => Some(next),
 			}
@@ -196,8 +203,10 @@
 	type Item = char;
 
 	fn next(&mut self) -> Option<char> {
-		// Safe as PctStr guarantees a valid byte sequence
-		self.inner.next().map(|x| x.unwrap())
+		// Credenza: escapes need not decode to UTF-8 (RFC 3987 allows `%88` alone, and iref builds
+		// PctStr unchecked), so an invalid sequence reads as U+FFFD. Identity (Eq, Ord, Hash) uses
+		// the decoded bytes, never these characters. See PATCHES.md.
+		self.inner.next().map(|x| x.unwrap_or(char::REPLACEMENT_CHARACTER))
 	}
 }
 
@@ -329,20 +338,7 @@
 impl PartialEq for PctStr {
 	#[inline]
 	fn eq(&self, other: &PctStr) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
@@ -351,40 +347,14 @@
 impl PartialEq<str> for PctStr {
 	#[inline]
 	fn eq(&self, other: &str) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
 impl PartialEq<PctString> for PctStr {
 	#[inline]
 	fn eq(&self, other: &PctString) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
@@ -396,21 +366,8 @@
 
 impl Ord for PctStr {
 	fn cmp(&self, other: &PctStr) -> Ordering {
-		let mut self_chars = self.chars();
-		let mut other_chars = other.chars();
-
-		loop {
-			match (self_chars.next(), other_chars.next()) {
-				(None, None) => return Ordering::Equal,
-				(None, Some(_)) => return Ordering::Less,
-				(Some(_), None) => return Ordering::Greater,
-				(Some(a), Some(b)) => match a.cmp(&b) {
-					Ordering::Less => return Ordering::Less,
-					Ordering::Greater => return Ordering::Greater,
-					Ordering::Equal => (),
-				},
-			}
-		}
+		// Credenza: decoded bytes (the same order as characters for UTF-8), see PATCHES.md
+		self.bytes().cmp(other.bytes())
 	}
 }
 
@@ -423,9 +380,11 @@
 impl hash::Hash for PctStr {
 	#[inline]
 	fn hash<H: hash::Hasher>(&self, hasher: &mut H) {
-		for c in self.chars() {
-			c.hash(hasher)
+		// Credenza: decoded bytes, consistent with Eq, see PATCHES.md
+		for b in self.bytes() {
+			b.hash(hasher)
 		}
+		hasher.write_u8(0xff)
 	}
 }
 
@@ -666,20 +625,7 @@
 impl PartialEq for PctString {
 	#[inline]
 	fn eq(&self, other: &PctString) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
@@ -688,40 +634,14 @@
 impl PartialEq<PctStr> for PctString {
 	#[inline]
 	fn eq(&self, other: &PctStr) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
 impl PartialEq<&str> for PctString {
 	#[inline]
 	fn eq(&self, other: &&str) -> bool {
-		let mut a = self.chars();
-		let mut b = other.chars();
-
-		loop {
-			match (a.next(), b.next()) {
-				(Some(a), Some(b)) if a != b => return false,
-				(Some(_), None) => return false,
-				(None, Some(_)) => return false,
-				(None, None) => break,
-				_ => (),
-			}
-		}
-
-		true
+		self.bytes().eq(other.bytes()) // Credenza: decoded bytes, see PATCHES.md
 	}
 }
 
@@ -747,9 +667,11 @@
 impl hash::Hash for PctString {
 	#[inline]
 	fn hash<H: hash::Hasher>(&self, hasher: &mut H) {
-		for c in self.chars() {
-			c.hash(hasher)
+		// Credenza: decoded bytes, consistent with Eq, see PATCHES.md
+		for b in self.bytes() {
+			b.hash(hasher)
 		}
+		hasher.write_u8(0xff)
 	}
 }
 
```
