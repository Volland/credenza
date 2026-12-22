## ADDED Requirements

### Requirement: Named queries are declared with budgets
A protocol MAY declare named queries, each with an id, typed parameters, a query template over its own types' graphs and budgets (`maxRows` up to 10,000, `maxSteps` and `maxBindings`), all counted by the evaluator; no budget is measured in wall-clock time (record-queries: "Query budgets are deterministic"). Install SHALL fail with `InvalidProtocol` when a budget is missing or too large, or when the template reads outside the protocol's types. Milestone: M3.

#### Scenario: Budget missing
- **WHEN** a named query declares no `maxRows`
- **THEN** install fails with `InvalidProtocol`

#### Scenario: Query reads another protocol
- **WHEN** a template matches graphs of a type from another protocol
- **THEN** install fails with `InvalidProtocol` naming the template
