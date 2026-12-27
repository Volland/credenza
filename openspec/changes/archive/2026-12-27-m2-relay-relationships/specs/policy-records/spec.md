## ADDED Requirements

### Requirement: Rate limits use node-time windows
An envelope rate limit SHALL count, per sender VID, the messages received in the sliding window `(m.at − w, m.at]` of node time, with `w` and the maximum count set in the rule; the fact `rate-exceeded` SHALL hold for the sender when the count, including this message, exceeds the maximum. Client-supplied times SHALL never enter the count. Milestone: M2.

#### Scenario: Limit reached
- **WHEN** the rule allows 10 messages per 60000 ms and a sender's 11th message arrives 59999 ms after its first
- **THEN** it is refused at stage `envelope` with the rule's id

#### Scenario: Window slides
- **WHEN** the same sender's next message arrives 60001 ms after its first
- **THEN** the first message is outside the window and the message passes the rate rule

#### Scenario: Backdated header
- **WHEN** a sender sets `dateCreated` an hour in the past on every message
- **THEN** the count uses node time only and the limit applies unchanged

### Requirement: Size, quota and block list at the envelope
Envelope rules SHALL be able to refuse by envelope size (`size-exceeded`, the TSP envelope's byte length against the rule's limit), by the owner file's size (`quota-exceeded`, bytes of blobs plus graph against the rule's limit, independent of the relay operator's quota) and by a block list of sender VIDs (`blocked`), all before any decryption. Milestone: M2.

#### Scenario: Oversized envelope
- **WHEN** the size rule's limit is 1048576 bytes and an envelope of 1048577 bytes arrives
- **THEN** it is refused at stage `envelope` with the rule's id and nothing is decrypted

#### Scenario: Blocked sender with relationship
- **WHEN** a sender with an accepted relationship is added to the block list
- **THEN** its next message is refused at stage `envelope` with the block rule's id
