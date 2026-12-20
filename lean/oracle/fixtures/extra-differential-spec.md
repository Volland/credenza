## ADDED Requirements

### Requirement: Relationship required before admission
A seeded spec with one more Differential scenario than the corpus has cases for.

#### Scenario: Stranger refused
- **WHEN** x
- **THEN** y

#### Scenario: Differential stranger with no case
- **WHEN** the oracle runs a scenario no case is named after
- **THEN** the scenario-coverage check names it
