# Draft issue for timothee-haudebourg/pct-str (for the owner to submit)

**Title:** `PctStr` `Eq`/`Ord`/`Hash` panic when escapes do not decode to UTF-8

`PctStr::chars()` unwraps the UTF-8 decoding of the escaped bytes ("Safe as PctStr guarantees a
valid byte sequence"), and `PartialEq`, `Ord` and `Hash` for `PctStr` and `PctString` iterate
`chars()`. The guarantee does not hold for values built with `new_unchecked`: `iref` 3.x builds
every IRI component that way, and RFC 3987 lets an IRI percent-encode any byte, so
`http://a.example/p%88` is a valid `Iri` whose path segment panics as soon as it is hashed or
compared (`called Result::unwrap() on an Err value: invalid UTF-8 sequence`, `src/lib.rs:200`).
`json-ld` hashes property IRIs during expansion, so any JSON-LD document with such a key aborts
the process. Found by fuzzing.

Reproduction (pct-str 2.0.0, iref 3.2.2):

```rust
use std::collections::HashSet;
let iri = iref::IriBuf::new("http://a.example/p%88".to_owned()).unwrap();
let mut set = HashSet::new();
set.insert(iri); // panics
```

Suggested fix: compare, order and hash the decoded bytes (`self.bytes()`), which gives the same
results as characters whenever the escapes decode to UTF-8, keeps distinct invalid escapes
distinct, and needs no unwrap; let `Chars` yield U+FFFD for an invalid sequence (or document that
`chars`/`decode` require a validated `PctStr`); and let `Bytes` read a malformed escape as a literal
`%` rather than unwrapping. A patch along these lines, with the reproducer as a test, is in
Credenza's `third_party/pct-str/PATCHES.md`.
