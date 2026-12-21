## ADDED Requirements

### Requirement: Widgets are ok
Every widget SHALL be ok.

#### Scenario: Machine-checked ok
- **WHEN** the proofs library builds
- **THEN** `widget_ok` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential ok
- **WHEN** the oracle runs kind `widget-trace` cases
- **THEN** Rust and the Lean model agree

### Requirement: Widgets are total
Every widget SHALL be total.

#### Scenario: Machine-checked total
- **WHEN** the proofs library builds
- **THEN** `widget_total` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential total
- **WHEN** the oracle runs kind `hybrid-signatures` cases
- **THEN** Rust and the Lean model agree
