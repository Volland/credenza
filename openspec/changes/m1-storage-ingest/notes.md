# Implementation notes: m1-storage-ingest

Decisions taken while implementing, where the design left a choice open or reality differed from it.

## N1. did:webvh vectors come from the companion test-suite repository (task 1.2)

The design pins the did:webvh specification at `decentralized-identity/didwebvh` commit `b471e09b`
and says its vectors are vendored from that commit. That commit carries no test vectors: the
repository holds the specification only. The vectors live in
`decentralized-identity/didwebvh-test-suite`, vendored at commit
`435139032d93903859fc090cbf2ee2100a2e45ff` (2026-11-04) under `crates/cz-identity/tests/vectors/`
with its Apache-2.0 licence. `PINS` names both commits. Each scenario has a `script.yaml` and, per
implementation, a `did.jsonl` and that implementation's `resolutionResult.json`; negative scenarios
are marked `negative: true`.

## N2. tiramemsu pin (task 1.1)

`tiramemsu` is pinned in the workspace `Cargo.toml` by git revision
`360167bdefeef4e3ec09ac24ab767bf859dca5dd` (main on 2026-12-23), which contains
`dc6914b914c5d00cc3ba921093bdafd96e55e24b` (the archived crypto-shredding change).

## N3. The blob key is a sealed literal of the record (design D2)

tiramemsu's crypto-shredding keeps its per-subject keys inside the file (AES-SIV, `seal_key`
table) and exposes no key material, so `cz-store` cannot encrypt blobs "under the record's
data-subject key" directly. Instead each record gets a random 256-bit ChaCha20-Poly1305 content
key, stored as the literal of the `sys:sensitive` predicate `cz:contentKey` on the record node.
tiramemsu seals that literal under the record's data-subject key, and `Tx::erase_subject(record)`
destroys it. After erasure the key reads as `Value::Erased` and the blob cannot be decrypted, which
is the property D2 asks for. The CID stays the associated data.
