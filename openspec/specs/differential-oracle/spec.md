# differential-oracle Specification

## Purpose

Defines how the Rust implementation of the critical path is checked against the Lean model: the shared case format, the two runners, generated and recorded cases, coverage, and how accepted differences are tracked. Case kinds are registered by the critical-path capabilities that use them; this change registers `decide`, `route` and `visible` for authorization-model.

## Requirements

### Requirement: Shared case format
Oracle cases and results SHALL be JSON lines whose structures use the same field names and constructor tags in the Lean model and in the Rust types; a case SHALL carry an `id`, a `kind` naming a registered case kind, and an optional `expect: "error"`; a result SHALL carry the case `id` and either a `result` or an `error`.

#### Scenario: Unknown kind
- **WHEN** a runner reads a case with kind `foo`
- **THEN** it emits an error result for that id and continues with the next case

#### Scenario: Registered kinds
- **WHEN** the case-kind registry is read after this change
- **THEN** it lists `decide`, `route` and `visible`, each with its coverage buckets

### Requirement: Lean runner
The Lean executable `cz-oracle` SHALL read cases from standard input and write one result per case to standard output, computed only by the verified definitions the theorems are stated about.

#### Scenario: Batch run
- **WHEN** 10,000 cases are piped to `cz-oracle`
- **THEN** exactly 10,000 result lines with matching ids are written

### Requirement: Results compared canonically
The Rust harness SHALL run every case through the Rust implementation and the Lean runner and compare results by equality of their JCS canonical forms; any difference SHALL fail the run unless the case is listed in the deviations file, and an error result from either side SHALL fail the run unless the case has `expect: "error"`.

#### Scenario: Disagreement
- **WHEN** the two implementations return different witnesses for one case
- **THEN** the run fails and reports the case, both results and the shrunk counterexample

#### Scenario: Both sides error
- **WHEN** both runners return an error for a generated case without `expect: "error"`
- **THEN** the run fails and names the case

### Requirement: Generated coverage
Each run SHALL generate at least 100,000 cases (10,000,000 nightly) and SHALL fail when any coverage bucket of a registered case kind did not occur in the run. For `decide` and `route` the buckets are every built-in refusal reason, every witness kind, both hosts and both `sealedTo` values; for `visible` they are true, false-by-clipping, false-by-revocation, false-by-expiry and false-by-scope.

#### Scenario: Empty bucket
- **WHEN** a generator change stops producing `author-binding` refusals
- **THEN** the run fails naming the empty bucket

### Requirement: Scenario corpus
The corpus SHALL contain at least one recorded case for every scenario of every critical-path capability, named after the scenario, and every recorded case SHALL be run on every CI run.

#### Scenario: Scenario without a case
- **WHEN** a `Differential` scenario of a critical-path spec has no corpus case named after it
- **THEN** the run fails and names the scenario

### Requirement: Disagreements become regression cases
On a disagreement, the harness SHALL write the shrunk case to `lean/oracle/cases/regressions/` under a file name derived from the case's content hash, and SHALL run every file in that directory on every run.

#### Scenario: Disagreement recorded
- **WHEN** a generated case makes the implementations disagree
- **THEN** a file named after the shrunk case's hash appears under `lean/oracle/cases/regressions/` and the run's report prints its path

#### Scenario: Fixed bug stays fixed
- **WHEN** the regression directory holds a case whose disagreement has been fixed
- **THEN** every later run executes it and passes

### Requirement: Deviations expire
A deviation entry SHALL name the case id, a reason and an expiry date; every run SHALL report all deviations and SHALL fail when the run's UTC date is past any entry's expiry.

#### Scenario: Expired deviation
- **WHEN** the run's UTC date is past a deviation's expiry
- **THEN** the run fails and names the entry
