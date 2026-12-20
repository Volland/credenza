# proof-policy Specification

## Purpose

Defines the CI-enforced rules that make a Lean proof in Credenza cover exactly the definitions the oracle runs, and that make the set of proven requirements explicit and checkable (adr:0017).

## Requirements

### Requirement: No unfinished proofs or user axioms
Neither the `Credenza` nor the `CredenzaProofs` library SHALL contain a declaration depending on `sorry` or `admit`, or declare an axiom; the check SHALL inspect elaborated declarations.

#### Scenario: Sorry through a helper
- **WHEN** a theorem depends on a helper lemma proven by `sorry`
- **THEN** the policy check fails and names both declarations

### Requirement: Verified modules are designated and total
Modules listed in `lean/policy/verified-modules.txt` SHALL import only `Init`, `Std` and other verified modules, and SHALL contain no `partial`, `unsafe` or `opaque` declarations; unbounded search SHALL use explicit fuel.

#### Scenario: Partial resolver
- **WHEN** a verified module declares chain resolution as `partial def`
- **THEN** the policy check fails and names the declaration

#### Scenario: Oracle shell may use Lean.Data.Json
- **WHEN** a module under `tools/Oracle` imports `Lean.Data.Json`
- **THEN** the policy check does not report it

### Requirement: Overrides need an equality theorem
In verified modules, `implemented_by` and `extern` SHALL be used only with a `@[csimp]` theorem equating the definition and its replacement.

#### Scenario: Override without csimp
- **WHEN** a verified definition carries `implemented_by` with no `@[csimp]` theorem
- **THEN** the policy check fails and names the definition

### Requirement: No native evaluation in proofs
No module SHALL use `native_decide`, `decide +native` or `bv_decide`.

#### Scenario: native_decide in a proof
- **WHEN** a proof module uses `native_decide`
- **THEN** the policy check fails and names the module and line

### Requirement: Axiom set of every theorem
Every theorem of `CredenzaProofs` SHALL depend only on `propext`, `Classical.choice` and `Quot.sound`.

#### Scenario: Unexpected reduction axiom
- **WHEN** a theorem depends on `Lean.ofReduceBool`
- **THEN** the policy check fails and lists the theorem and its axioms

#### Scenario: Trusted compiler axiom
- **WHEN** a theorem depends on `Lean.trustCompiler`
- **THEN** the policy check fails and lists the theorem and its axioms

### Requirement: Theorem index for proven requirements
A requirement SHALL count as proven exactly when it has a scenario whose name begins with `Machine-checked`; `lean/policy/theorem-index.toml` SHALL map each proven requirement to existing theorems that pass the axiom rule and whose statement refers to at least one constant defined in a verified module. The check SHALL be strict for `openspec/specs`, report-only for active changes, and strict for a named change with `--change <name> --strict`.

#### Scenario: Unindexed proven requirement
- **WHEN** a spec requirement has a `Machine-checked` scenario and no index entry
- **THEN** the strict check fails and names the requirement

#### Scenario: Pending change
- **WHEN** an active change has a proven requirement whose theorem is not written yet
- **THEN** the default check lists it as pending without failing, and `--change <name> --strict` fails

#### Scenario: Theorem unrelated to the model
- **WHEN** an index entry names a theorem whose statement mentions no constant of a verified module, such as `True`
- **THEN** the check fails and names the entry

### Requirement: Gates are self-tested
Every policy rule SHALL run in CI on every commit, and the checker SHALL have a self-test with at least one seeded violation per rule that it rejects with that rule's identifier.

#### Scenario: Seeded violation missed
- **WHEN** a change to the checker stops rejecting a seeded fixture
- **THEN** the self-test fails naming the rule
