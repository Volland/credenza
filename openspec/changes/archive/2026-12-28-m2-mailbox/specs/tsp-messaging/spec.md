## MODIFIED Requirements

### Requirement: Payload is a canonical Credenza message
The payload of a Credenza TSP message SHALL be the UTF-8 JCS form of `{"type":"credenza/message/v1","message":M,"authorSig":S}` with optional `"data"` (base64url), where `M` is the inner message of record-ingest, or a `credenza/mailbox/v1` operation. A non-canonical payload, or a wrapper with unknown or missing keys, SHALL be refused with `(admission, "payload-malformed")`; the fields of `M` SHALL be judged by record-ingest's rule `malformed-message`. Milestone: M2.

#### Scenario: Canonical payload round-trips
- **WHEN** a payload is decoded and re-encoded with JCS
- **THEN** the bytes are identical to the received bytes

#### Scenario: Non-canonical payload is refused
- **WHEN** a payload arrives whose keys are not in JCS order (for example `"protocol"` before `"path"`)
- **THEN** it is refused with `(admission, "payload-malformed")` and a refusal receipt records the sender VID, payload size and node time

#### Scenario: Unknown field is refused
- **WHEN** the wrapper contains an extra key `"priority": 1` beside `message`
- **THEN** it is refused with `(admission, "payload-malformed")`; unknown keys are never ignored

#### Scenario: Unknown message field is refused
- **WHEN** `message` contains an extra field `"priority": 1`
- **THEN** it is refused with `(admission, "malformed-message")`, the same rule as a message submitted without TSP

#### Scenario: Client date is informational
- **WHEN** a message carries `dateCreated` of 2030-01-01 and arrives at node time `t`
- **THEN** every grant window, revocation and view check uses `t`, and `dateCreated` is stored only as a provenance statement

## ADDED Requirements

### Requirement: Mailbox operations are typed TSP payloads
A mailbox operation SHALL travel as the UTF-8 JCS form of `{"type":"credenza/mailbox/v1","op":O}` with optional `"grant"`, `O` being a `pull`, `ack`, `claim`, `release` or `subscribe` in the mailbox encoding. The actor SHALL be the innermost TSP sender VID, with the named grant only if its grantee is that VID. An operation SHALL carry no author signature and SHALL never be stored as a record, an entry or a receipt. Milestone: M2.

#### Scenario: Operation shapes
- **WHEN** an operation is encoded
- **THEN** `O` is `{"t":"pull","cursor":n,"filter":F,"limit":n}`, `{"t":"ack","target":A}`, `{"t":"claim","dur":ms,"h":h}`, `{"t":"release","h":h}` or `{"t":"subscribe","cursor":n,"filter":F}`, with `F` = `{"protocol"?,"sender"?}` and `A` = `{"h":h,"t":"one"}` or `{"seq":n,"t":"upTo"}`, all in JCS form

#### Scenario: Operations write no entry
- **WHEN** an agent pulls, claims, releases and acks over TSP
- **THEN** the mailbox sequence is unchanged by the operations themselves, and no receipt names them

#### Scenario: Grant of another grantee
- **WHEN** a VID sends an operation naming a grant whose grantee is a different VID
- **THEN** the reply is `error "no-authority"` and nothing changes

#### Scenario: Malformed operation
- **WHEN** an operation carries an extra key `"priority": 1`, or its keys are not in JCS order
- **THEN** the reply is `error "payload-malformed"` and nothing changes

### Requirement: Mailbox replies are sealed to the sender
The reply to a mailbox operation SHALL be the JCS form of `{"type":"credenza/mailbox-reply/v1","reply":R}`, sealed to the operation's sender, where `R` is the mailbox reply, or for `subscribe` `{"t":"delivery","ended":null|"grant-revoked","es":[..]}`. Milestone: M2.

#### Scenario: Agent pulls over TSP
- **WHEN** an agent whose grant gives `read` on protocol `P` sends `pull` naming that grant, sealed to the owner's store
- **THEN** the reply sealed back to the agent carries the entries of `P` after the cursor, exactly as a local pull by that grantee returns them

#### Scenario: Subscribe over TSP
- **WHEN** an agent sends `subscribe` with a cursor
- **THEN** the reply is a delivery of the entries a pull would return, with `ended` set once the grant's chain is revoked
