# Credenza in Lean

The executable specification of Credenza's critical path (adr:0017). Rust refines these models and is
differential-tested against them through the `cz-oracle` executable (added by `m0-authz-model`).

| Library | What | May import |
|---|---|---|
| `Credenza` (`src/`) | verified models: `Credenza.Authz`, `Credenza.Crypto` | `Init`, `Std`, other verified modules |
| `CredenzaProofs` | theorems about the `Credenza` definitions | Mathlib |
| `Policy` (`tools/Policy`) | `policy-check`, the proof-policy checker | Lean |

Toolchain `leanprover/lean4:v4.34.0`, Mathlib `5ed2965256430c3649e86755f9576b54eca72435`, the same pins as
`../lean-tiramemsu`. After cloning: `lake exe cache get && lake build`.

## When a proof counts

`lake exe policy-check` enforces, on every commit:
- no `sorry` (also through helpers) and no project axioms;
- every theorem depends only on `propext`, `Classical.choice` and `Quot.sound`, so `Lean.ofReduceBool` and
  `Lean.trustCompiler` are rejected;
- verified modules (listed in `policy/verified-modules.txt`) are total (no `partial`, `unsafe`, `opaque`),
  import only `Init`, `Std` and verified modules, and use `implemented_by`/`extern` only with a `@[csimp]`
  equality theorem;
- no `native_decide`, `decide +native` or `bv_decide` anywhere;
- the **theorem index** (`policy/theorem-index.toml`): a requirement is proven exactly when its spec has a
  `Machine-checked …` scenario, and then the index must map it to existing theorems of `CredenzaProofs` that
  pass the axiom rule. Strict for `openspec/specs`, report-only (`pending:`) for open changes, strict for one
  change with `--change <name> --strict` before it is archived;
- **`index-mentions-model`**: an indexed theorem's statement must use a constant declared in a verified
  module, so `theorem trivial_true : True` cannot mark a requirement proven. Whether the theorem states the
  *whole* requirement remains a review question.

`lake exe policy-check --self-test` runs one seeded fixture per rule (see `tools/Policy/README.md`).

## Adding a Lean-guided requirement

Always in this order; never write the Rust before the Lean model of the same requirement exists.

1. **Types** in a verified module (`src/Credenza/<Area>/…`), first-order so they serialize to JSON one-to-one.
2. **Definition**: the executable decision function, total, with explicit fuel for any search.
3. **Theorem** in `CredenzaProofs`, stated about that definition (never a separate copy).
4. **Index**: add `[[requirement]]` with `spec`, `name` (the requirement's exact name) and `theorems` to
   `policy/theorem-index.toml`.
5. **Oracle case**: register the case kind and its JSON shape for `cz-oracle`.
6. **Rust**: implement the refinement in the matching `cz-*` crate.
7. **Differential test**: generated and recorded cases through `cz-oracle`, Rust and Lean compared after JCS.

## Inputs the node supplies

The authorization model (`Credenza.Authz`) decides from what it is given; its theorems hold for those inputs, and M1 ingest must produce them as follows.

- `Message.at`, a grant's window and a revocation's time are **node time**: the receiving node's clock, increasing within one owner file. A client's `dateCreated` never reaches the model; M1 maps a grant's `validFrom`/`validUntil` to node time when it ingests the grant.
- `Message.sender` and `Message.sealedTo` come from the **TSP envelope**: the sending VID, and whether the receiver VID is the owner's (`owner`) or the node's (`node`). On the relay, a message `sealedTo = owner` is decided from the envelope alone.
- `Message.authorSigOk` and `Grant.proofOk` are the results of **verification at ingest**: the author's composite signature over the message, and the grant credential's proof.
- `State.facts` are **named predicates** about VIDs (`kyc`, `ban`, …), computed by M1 before `decide` runs.
- `State.relationships` are the VIDs with an established TSP relationship with the owner.
