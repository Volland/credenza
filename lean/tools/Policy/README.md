# policy-check

The proof-policy checker (openspec `proof-policy`, design D5 of `m0-toolchain`).

**Ported from** `../lean-tiramemsu/tools/Policy` at commit
`9b2adfbf5229802398b21bbb8aaca37b680ba9a6` (Lean v4.34.0, Mathlib
`5ed2965256430c3649e86755f9576b54eca72435`). `Toml.lean` and `Index.lean` are unchanged copies.

**Rule identifiers kept from the source:** `no-sorry`, `no-user-axiom`, `axiom-set`,
`verified-total`, `override-csimp`, `verified-imports`, `runtime-imports`, `no-native-decide`,
`theorem-index`.

**Changed:** no `bv_decide` allowlist (Credenza forbids `bv_decide`; it is reported by
`no-native-decide`, so `bv-decide-scope` and `bv-allowlist-scope` are gone), no `no-stray-c`.

**Added:** `index-mentions-model`: an indexed theorem's statement must use a constant declared in a
verified module, so a theorem unrelated to the model (say `True`) cannot mark a requirement proven.

## Running

From `lean/`:

```bash
lake build PolicyFixtures policy-check
lake exe policy-check                              # all rules; index strict for openspec/specs
lake exe policy-check --change <name> --strict     # pre-archive run of one change
lake exe policy-check --self-test [rule-id ...]    # seeded fixtures, one or more per rule
```

Fixtures are in `Fixtures/Fixture/*.lean` (Lean modules, library `PolicyFixtures`) and
`Fixtures/index/` (a spec tree and index files).
