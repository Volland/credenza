# Local-first sync and capability-based access control stacks as DWN alternatives (as of December 2026)

Scope: Keyhive/Automerge, UCAN 1.0 (with Storacha), Biscuit, Willow/Meadowcap/Earthstar, p2panda, Iroh, Jazz, Ditto/ElectricSQL/PowerSync, Spritely Goblins/OCapN, Veilid, agent integrations, and formally verified authorization. Comparison baseline is Credenza: grants as W3C VCs, attenuation-only delegation chains, cascading revocation, restrict-only policy, owner-canonical partial replication over TSP, a bitemporal never-forget store with crypto-shredding, and Lean 4 proofs of the authorization core.

Method note: about 30 searches and page fetches. Several pages were read through a summarizing fetcher, so exact quotes are paraphrased unless marked. Where a page showed a day and month without a year, the year is inferred and marked as such.

## What is the technical state of each project (authorization, encryption, sync, identity, verification, maturity, agents)?

### Takeaway
Keyhive (Ink & Switch) is the closest peer to Credenza in ambition. It has convergent capabilities as a grow-only CRDT, implicit cascading revocation, BeeKEM group key agreement, encrypted sync through blind relays, and a hybrid post-quantum plan for early 2027. It is still alpha and has no machine-checked proofs of its capability graph. UCAN 1.0 and Biscuit are mature token formats without stores. Willow/Meadowcap has the best-specified data model and private sync but no revocation. p2panda and Jazz ship group encryption but with weaker formal grounding. None of these stacks offers first-class AI-agent permissions. Agent authorization work is happening in centralized ReBAC/PBAC engines (OpenFGA, Cerbos) and token papers (Biscuit-based AIP).

### Cited Findings

#### Keyhive / Beelay / Automerge (Ink & Switch)
- Keyhive is an Ink & Switch project (2024–2026) to add access control to local-first apps. It uses "convergent capabilities" whose authorization state is a CRDT, so replicas that have seen the same delegations and revocations reach the same answer in any delivery order — [Ink & Switch project page](https://www.inkandswitch.com/project/keyhive/); [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- The design is SPKI-style signed, content-addressed certificates plus ocap-style evaluation over a stateful graph. A delegation records issuer, audience, power level and subject, and **names no proof**. Whether it conveys authority is evaluated over the whole certificate set as a fixed point, not as a chain walk, so cycles among groups are harmless — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- Power levels are totally ordered: Relay < Read < Edit < Admin. Only Admin acts on the graph. Authority is reachability: the minimum of the hops along a route, the maximum across routes. Sub-delegation **cannot be restricted** (no "non-delegable" flag), so the advice is to delegate the narrowest level — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- Revocation semantics:
  - A revocation by the delegation's issuer or audience breaks it on every route. Others can only break it on routes within their "admin reach", which is computed with revocations ignored.
  - Concurrent revocations both stand, with no tiebreak and no seniority rule. Two Admins can revoke each other ("mutual destruction"), and this is resolved by rotating the role.
  - Revoking a delegation implicitly ends everything that depends on the audience's standing, without enumerating it (cascade).
  - Revoked certificates are retained, and re-grants cite the revocation.

  — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- The certificate set is grow-only and merged by set union, a state-based CRDT. "No delivery order undoes an applied revocation." Stated limits: no delegator-independence (your delegations die with your standing, though a revoker can "adopt" them); relays must see membership to evaluate the graph; ordering is causal, not temporal, so a genuinely old operation arriving late looks the same as a back-dated one (threat T5) — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- The notebook calls revocation "retrocausal": authority depends on the set of certificates, not their arrival order, and revocation adds a signed statement and never deletes one. The CALM theorem is cited as the reason metadata only grows — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/)
- Encryption, BeeKEM:
  - BeeKEM is a continuous group key agreement (CGKA) that needs no central server and uses only a causal order.
  - It is logarithmic in the common case and linear in the worst case (about n log n space), and targets groups of thousands.
  - Concurrent updates are handled with "conflict keys" so that forward secrecy and post-compromise security are preserved.
  - The capability graph determines BeeKEM tree membership: Read and above are leaves, Relay-only principals are not.

  — [Keyhive notebook, entry 02 (2025-01-21)](https://www.inkandswitch.com/keyhive/notebook/); [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- A guest notebook post (2026-07-31) formalizes BeeKEM security and defines "cross-fork security", which protects against an attacker who compromises a user on one concurrent branch and uses that state against another. A κ parameter trades concurrency tolerance against forward secrecy — [Keyhive notebook, entry 06](https://www.inkandswitch.com/keyhive/notebook/)
- Sync, Beelay:
  - RPC over any confidential transport, syncing only what each side is authorized for.
  - Ed25519-signed messages with an audience field and timestamp against MITM and replay.
  - Staged sync: membership graph, then document collection, then per-document CGKA ops and content.
  - Sedimentree compresses encrypted history into chunks a blind server can sync.
  - RIBLT set reconciliation uses about 1.35–1.7× symbols relative to the set difference, about two round trips in the common case.

  — [Keyhive notebook, entry 05 (2025-03-13)](https://www.inkandswitch.com/keyhive/notebook/)
- Post-quantum plan (notebook, December 2026):
  - Hybrid ML-DSA-65 + ECDSA P-384 for identities and signatures, and ML-KEM-768 + P-384 for BeeKEM. XChaCha20-Poly1305 and BLAKE3 are unchanged.
  - Delegations grow about 50×. Mitigations proposed: batch signatures over a Merkle mountain range and an identifier table.
  - A proof of concept is on a `pq` branch. PQ Keyhive is targeted for early 2027, after review by academic cryptographers and a red team, before 1.0 GA.
  - Browsers lacking ML-DSA in WebCrypto will not be supported. Non-extractable WebCrypto keys are used.
  - Sync-server connections already use hybrid X25519MLKEM768.

  — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/) (the note also cites a December 2026 NSA advisory; not independently verified)
- Maturity:
  - Pre-alpha code (beelay-core, keyhive_core, keyhive_wasm) was released in March 2025, unaudited and not for production — [Keyhive notebook, entry 04](https://www.inkandswitch.com/keyhive/notebook/).
  - By August 2026, `@automerge/automerge-repo-keyhive` ("ARK") is **alpha**. It has an API guide covering identity, protected documents, grant/revoke, and "who has access to what" queries, plus a Todo MVC demo — [This Month in Automerge: August '26](https://automerge.org/blog/2026-august/).
  - automerge-repo v2.6.0 alphas carry the related work, and Subduction (sync) was expected to reach Keyhive — [This Month in Automerge: July '26](https://automerge.org/blog/2026-july/).
  - An October 2026 pushwork PR uses Keyhive directly, limited to "Keyline relays (auth graph), no BeeKEM or AM signatures" for now — [pushwork PR #56](https://github.com/inkandswitch/pushwork/pull/56).
- Automerge's Rust repo implementation samod 0.13.0 is wire-compatible with the JS automerge-repo — [Automerge August '26](https://automerge.org/blog/2026-august/)
- Agent-adjacent: a Keyhive + ATProto prototype does "governed publishing". A Keyhive grant gates publishing, an intent record with a hash of the authorized content is written first, and a hash mismatch blocks the publish — [Automerge August '26](https://automerge.org/blog/2026-august/). The Keyhive notebook does not cover agents — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/)
- Talks: "Automerge + Keyhive Design Overview" (Alex Good, Brooklyn Zelenka) at FOSDEM 2026 — [FOSDEM 2026](https://fosdem.org/2026/schedule/event/automerge); "Safe in the Keyhive" at Local-First Conf 2025 — [LoFi Conf 2025](https://localfirstconf-2025-release.vercel.app/schedule/talks-day-1/safe-in-the-keyhive)

#### UCAN 1.0 (UCAN Working Group) and Storacha
- The core spec is labeled "Version 1.0.0":
  - Canonical DAG-CBOR envelope: a signature over a payload with a Varsig v1 header, under the tag `ucan/<subspec>@<version>`.
  - Required fields: `iss`, `aud`, `sub`, `cmd`, `args`, `nonce`, `exp`. Non-expiring tokens set `exp: null`.
  - Delegation and Invocation are REQUIRED sub-specs. Promise and Revocation are RECOMMENDED.
  - Each delegation must restate or attenuate. `did:key` is required. Ed25519 (recommended), P-256 and secp256k1 are required algorithms.

  — [ucan-wg/spec](https://github.com/ucan-wg/spec)
- Chains are self-verifiable without a central authority. However, the executor must verify resource ownership at execution time, and validation fails if a CID cannot be dereferenced, so fully offline validation is not always possible — [ucan-wg/spec](https://github.com/ucan-wg/spec)
- Revocation is a separate sub-spec. A revoker is any issuer in the proof chain, revocation is irreversible, and it invalidates a delegation by CID as a "last line of defense" that does not undo completed actions — [ucan-wg/spec](https://github.com/ucan-wg/spec); [UCAN revocation page](https://ucan-website.pages.dev/revocation). Revocation is eventually consistent by design — [ucan-wg discussion #120](https://github.com/ucan-wg/spec/discussions/120)
- Status ambiguity: the WG org page links a 2025-07-16 note, "spec v1, 3 implementations", and spec repos were still updated in 2026 (spec Oct 22, 2026; revocation Aug 21, 2026; delegation and invocation Jul 8, 2026). I found no single "1.0 final" announcement — [UCAN WG GitHub](https://github.com/ucan-wg). The iso-ucan library shipped 1.0.0 on 2026-09-30 — [iso-ucan v1.0.0](https://github.com/hugomrdias/iso-repo/releases/tag/iso-ucan-v1.0.0). A third-party project notes that 1.0 "changes the token format and splits delegation from invocation" — [weave issue #19](https://github.com/leifriksheim/weave/issues/19)
- No UCAN post-quantum algorithm is listed in the core spec's required set — [ucan-wg/spec](https://github.com/ucan-wg/spec). Varsig ("multiformat for cryptographic signatures") is the algorithm-agility hook — [UCAN WG GitHub](https://github.com/ucan-wg)
- Storacha defines a `ucan/revoke` capability described as a successor to the WG revocation proposal. Its agents are local keypairs that invoke capabilities through the ucanto RPC framework — [@storacha/capabilities ucan.d.ts](https://cdn.jsdelivr.net/npm/@storacha/capabilities@2.3.1/dist/ucan.d.ts); [@web3-storage/access readme](https://cdn.jsdelivr.net/npm/@web3-storage/access@20.3.0/readme.md). No 2026 Storacha release notes were found.

#### Biscuit (Eclipse Biscuit)
- A token is a chain of blocks: an authority block followed by attenuation blocks of Datalog checks (`check if`, `check all`, `reject if`). Each block carries the next public key and is signed by the previous key, using ephemeral keys, so anyone can attenuate offline and blocks cannot be removed — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications)
- Third-party blocks let an external party sign a block (for example, attesting a fact), which requires Datalog ≥3.2. Sealed tokens add a final signature that prevents further attenuation — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications)
- Revocation IDs are per-block signatures, including the alternate ECDSA malleable form. Revocation checking is left to the verifier's deny-list — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications)
- Algorithms: Ed25519 by default, plus ECDSA P-256 and P-384, which can vary per block. No PQ algorithm is listed. The format is designed to fit in HTTP cookies, with symbol tables. The authorizer has a Datalog step limit (default 1000) and deserialization size limits — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications)
- Datalog 3.3 adds `reject if`, closures, arrays/maps, null and external functions. Biscuit-rust 6.0.0 shipped 2025-06-18 and v3.3 tooling 2025-08-06 — [docs.rs biscuit-auth 6.0.0](https://docs.rs/crate/biscuit-auth/6.0.0/source/src/token/mod.rs); [Eclipse Biscuit governance](https://projects.eclipse.org/projects/technology.biscuit/governance)

#### Willow Protocol / Meadowcap / Earthstar
- The Meadowcap spec is "Final (as of 21.11.2025)" — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- Two namespace models: **communal** (each subspace is owned by its author key) and **owned** (the namespace key owns everything, delegates, and can overwrite others, which supports moderation) — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- Capabilities are read or write. Delegation signs the existing capability plus the new holder's key, verification is recursive to the root, and each delegation can only narrow the granted **area** (subspace × path prefix × timestamp range). Write capabilities are enforced in the data model, read capabilities in the replication layer, via Private Interest Overlap — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- **No formal revocation.** The practical tools are time-limited capabilities that are not renewed, and overwrite entries with later timestamps — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- Willow sync aims for peers to "discover common interests without disclosing any non-shared information" (private set intersection) — [Earthstar Open Collective update](https://opencollective.com/earthstar/updates/willow-and-earthstars-sping); [jzhao notes](https://jzhao.xyz/thoughts/Willow-Protocol)
- Implementations:
  - willow-rs meadowcap 0.2.0, data model without a store, about 423 days old in late 2026 — [willow-rs releases](https://github.com/earthstar-project/willow-rs/releases).
  - willow-go v0.2.0, "pre-MVP, no sync or persistent store yet", byte-compatible with willow_rs — [willow-go](https://github.com/Deln0r/willow-go).
  - Earthstar v11 on Willow is in beta — [ecosyste.ms Earthstar](https://awesome.ecosyste.ms/projects/github.com%2Fearthstar-project%2Fearthstar).
  - NLnet funds Earthstar encryption work — [NLnet EarthstarEncryption](https://nlnet.nl/project/EarthstarEncryption/).
- iroh-willow is "not released yet" on docs.rs — [docs.rs iroh_willow](https://docs.rs/iroh-willow/latest/iroh_willow/)

#### p2panda
- p2panda-auth is a "convergent, offline-first" access-control CRDT for groups, with access levels Pull, Read, Write and Manage — [p2panda blog, Aug 2025](https://p2panda.org/2025/08/27/notes-convergent-access-control-crdt.html); [Access Control in Decentralised Systems](https://p2panda.org/2025/07/28/access-control.html)
- p2panda-encryption provides group and message encryption (local-first group encryption design) — [p2panda group encryption post, Feb 2025](https://p2panda.org/2025/02/24/group-encryption.html). Group control messages are **unencrypted**, so network observers can infer membership — [p2panda-encryption README](https://github.com/p2panda/p2panda/blob/main/p2panda-encryption/README.md)
- Release train (years inferred as 2026 from the iroh 1.x dependency):
  - v0.7.0 (07 Jul): stabilised core header, iroh 1.0.0, SQLite key and spaces stores.
  - v0.8.0 (09 Nov): encrypted spaces and group management in the high-level API, plus an `Authoriser` for allow/block lists. The release notes say it **"contains known security vulnerabilities in spaces"**, with fixes not included.
  - v0.8.3 (08 Dec): iroh v1.6.0.
  - v1.0 is "over the horizon", and spaces are the "last big feature" before it.

  — [p2panda releases](https://github.com/p2panda/p2panda/releases)
- Encryption uses hpke-rs, which had RUSTSEC fixes — [p2panda releases](https://github.com/p2panda/p2panda/releases)

#### Iroh (n0)
- iroh 1.0.0 shipped 2026-06-15 ("dial keys, not IPs"), and later 1.x patch and minor releases followed — [iroh CHANGELOG](https://github.com/n0-computer/iroh/blob/main/CHANGELOG.md); [iroh releases](https://github.com/n0-computer/iroh/releases). p2panda was on iroh v1.6.0 by December — [p2panda releases](https://github.com/p2panda/p2panda/releases)
- iroh-docs was "not yet ready for a 1.0" as of the v0.35 post (pre-1.0, possibly stale). Its releases tracked iroh 1.0.0-rc.1 — [iroh v0.35 blog](https://www.iroh.computer/blog/iroh-0-35-prepping-for-1-0); [iroh-docs releases](https://github.com/n0-computer/iroh-docs/releases)
- iroh is transport plus connectivity (QUIC, relays, hole-punching) with no authorization model of its own. p2panda added "iroh bearer auth for relays" in v0.7.1 — [p2panda releases](https://github.com/p2panda/p2panda/releases)

#### Jazz (Garden Computing)
- Every CoValue is owned by a Group or an Account, and Groups grant roles (reader, writer, admin). Transaction validity depends on the signer's role in the owning group, and only admins change roles or create invites — [Jazz docs: Groups as permission scopes](https://classic.jazz.tools/docs/react/permissions-and-sharing/overview)
- Encryption: a symmetric group read key encrypts all transactions in the group's CoValues, and admins reveal it to readers and above. Removing a member rotates the key. **Removed members can still read data they already had.** Primitives are ed25519, xsalsa20 and BLAKE3 — [Jazz encryption docs](https://classic.jazz.tools/docs/react/reference/encryption)
- Groups can be members of other groups, giving hierarchical inherited roles (third-party skill guide) — [Tessl Jazz permissions skill](https://tessl.io/registry/skills/github/garden-co/classic-jazz/jazz-permissions-security--jazz-permissions-security)
- The docs split into "classic.jazz.tools" and "jazz.tools", which suggests a new major version. Current-version permission pages returned 404 when fetched, so the new model is unverified — [classic Jazz docs](https://classic.jazz.tools/docs/react/reference/encryption)
- Agents: Jazz ships an MCP server for searching its docs only, not for data access — [Jazz MCP server docs](https://classic.jazz.tools/docs/react/tooling-and-resources/mcp-server). A community MCP server offers CRUD and sync on Jazz apps — [Glama jazz-mcp-server](https://glama.ai/mcp/servers/bensleveritt/jazz-mcp-server)

#### Ditto, ElectricSQL, PowerSync (centralized-authority sync engines)
- PowerSync: authorization is server-side sync rules / Sync Streams parameterized by JWT claims — [PowerSync docs](https://docs.powersync.com/llms.txt); [2026 sync-engine comparison](https://www.pistack.xyz/posts/2026-10-21-local-first-sync-engines-electricsql-powersync-triplit/)
- ElectricSQL: legacy permissions (DDLX) were "not yet implemented", and the legacy product was discontinued. The new Electric delegates authorization to "your API + proxy" — [legacy Electric permissions](https://legacy.electric-sql.com/docs/usage/data-modelling/permissions); [PowerSync vs Electric](https://www.powersync.com/blog/electricsql-vs-powersync); [2026 comparison](https://www.pistack.xyz/posts/2026-10-21-local-first-sync-engines-electricsql-powersync-triplit/)
- Ditto: a competitor (PowerSync) describes Ditto auth as "prescriptive". No primary Ditto permission doc was checked — [PowerSync: Ditto vs PowerSync](https://powersync.com/blog/ditto-vs-powersync)

#### Spritely Goblins / OCapN
- Goblins 0.18.0 ("sleepy actors") made a breaking OCapN change: it dropped `op:deliver-only` in favor of a single `op:deliver` and bumped the protocol version — [Spritely Goblins 0.18.0](https://spritely.institute/news/spritely-goblins-v0-18-0-sleepy-actors.html). The April 2026 date comes from a secondary note — [capos research note](https://capos-93z.pages.dev/research/spritely-captp-ocapn)
- OCapN drafts warn that they are "likely to change significantly". The plan is to take them to IETF or W3C after a first agreed version — [Introducing OCapN](https://spritely.institute/news/introducing-ocapn-interoperable-capabilities-over-the-network.html); [ocapn repo](https://github.com/ocapn/ocapn/)
- Model: live object references (ocaps) over CapTP, rather than certificates. Revocation is done by caretaker or forwarder patterns (from general ocap literature, not verified in fetched sources)

#### Veilid
- Veilid is an "open-source, peer-to-peer, mobile-first, networked application framework" with a DHT and private routing — [Veilid overview](https://veilid.com/docs/overview/)
- Evidence of 2026 activity is indirect: downstream bumps to veilid-core 0.5.2 (2026-02-05) and 0.5.5 (2026-06-30) — [whirm/veilnet](https://codeberg.org/whirm/veilnet); [kstrauser/veilnet](https://codeberg.org/kstrauser/veilnet). Still pre-1.0. No capability or delegation layer was found.

### Inferences
- Keyhive is the direct technical competitor to Credenza's authorization core. Both use attenuating delegation, cascading revocation, never-delete revocation facts, and hybrid post-quantum crypto. Keyhive does it without proofs and without a VC/DID interoperability story. Credenza does it with Lean proofs and VC grants, but owner-canonical, so without multi-admin offline convergence.
- UCAN and Biscuit are token formats, not stores. They compete with Credenza's grant wire format, not with the store. Credenza could accept or emit them at the edges.
- Willow/Meadowcap is the best fit for "partial replication by capability area", but it has no revocation and no encryption at rest. It is a reference design for area-scoped sync more than a competitor.
- p2panda and Jazz show that shipping group E2EE in production-ish SDKs is feasible, but both leak membership metadata or keep old-data access after removal. That is a gap Credenza could close: it has crypto-shredding, and an owner-canonical design hides membership from relays.

## Which design patterns are stronger or weaker than VC-based grants (token size, offline verification, revocation, privacy, group membership changes, convergence of concurrent revocation)?

### Takeaway
VC grants with attenuation-only chains sit between Biscuit and UCAN (compact, offline, self-contained chains) and Keyhive (a graph-evaluated set of certificates). Keyhive's set-of-facts plus fixed-point evaluation gives order-independent convergence of concurrent revocations and implicit cascades without chain embedding. Biscuit's Datalog checks give richer offline attenuation. Willow shows that time and area-bounded capabilities can substitute for revocation. VC grants are likely larger than all of these, especially with post-quantum composite signatures, and Keyhive measured a roughly 50× size blow-up for PQ delegations.

### Cited Findings
- **Token size.**
  - Biscuit is explicitly designed to fit in HTTP cookies (symbol tables, compact binary) — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications).
  - UCAN uses canonical DAG-CBOR plus varsig — [ucan-wg/spec](https://github.com/ucan-wg/spec).
  - Keyhive measured about 50× larger delegations under hybrid ML-DSA-65 + P-384 and proposes Merkle-mountain-range batch signatures and identifier tables to compensate — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/).
- **Offline verification.**
  - Biscuit attenuation and verification are fully offline given the root public key — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications).
  - Meadowcap verification is recursive signature checking to the namespace or subspace root — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html).
  - UCAN chains are self-verifiable, but the executor must check resource ownership and dereference proof CIDs at execution time — [ucan-wg/spec](https://github.com/ucan-wg/spec).
  - Keyhive delegations name no proof. Validity needs the whole certificate set, so the verifier must hold the graph rather than a self-contained chain — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md).
- **Revocation.**
  - UCAN: by CID, any issuer in the chain, irreversible, eventually consistent — [ucan-wg/spec](https://github.com/ucan-wg/spec); [discussion #120](https://github.com/ucan-wg/spec/discussions/120).
  - Biscuit: per-block revocation IDs checked against a verifier-side list — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications).
  - Meadowcap: none. Use expiry plus overwrite — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html).
  - Keyhive: revocation as an added fact, an implicit cascade through reachability, and "adoption" by the revoker to keep downstream delegations alive — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md).
- **Concurrent revocation convergence.** In Keyhive, the grow-only set and union merge make the result order-independent. Concurrent mutual revocations both stand, with no seniority, and are resolved by role rotation. The causal (not temporal) ordering means back-dating is indistinguishable from late arrival — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md). p2panda describes its auth as a convergent offline-first CRDT — [p2panda blog](https://p2panda.org/2025/08/27/notes-convergent-access-control-crdt.html).
- **Privacy.**
  - Keyhive relays must see the membership graph — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md).
  - p2panda control messages are plaintext, so membership leaks — [p2panda-encryption README](https://github.com/p2panda/p2panda/blob/main/p2panda-encryption/README.md).
  - Willow sync aims at private interest overlap, revealing nothing not shared — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html); [Earthstar update](https://opencollective.com/earthstar/updates/willow-and-earthstars-sping).
  - Beelay uses "pull" access so only authorized principals retrieve even ciphertext — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/).
- **Group membership changes.**
  - Jazz rotates the group read key on removal, but removed members keep old data — [Jazz encryption docs](https://classic.jazz.tools/docs/react/reference/encryption).
  - BeeKEM gives O(log n) common-case updates, forward secrecy and post-compromise security under concurrency, and membership is driven by the capability graph — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/).
- **Expressiveness of attenuation.**
  - Biscuit: arbitrary Datalog checks, including `reject if` and third-party attested facts — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications).
  - UCAN 1.0: command plus policy predicates over args — [ucan-wg/spec](https://github.com/ucan-wg/spec).
  - Meadowcap: geometric area (subspace × path × time) — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html).
  - Keyhive: only a four-level power lattice, and sub-delegation cannot be forbidden — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md).

### Inferences
- **Where VC grants are stronger:**
  - Ecosystem interoperability: VC/DID wallets, issuers and verifiers.
  - Richer claims and metadata (purpose, terms, evidence) than Keyhive's power levels or Meadowcap areas.
  - A self-contained chain, unlike Keyhive's graph dependence.
  - Proofs: Credenza's Lean-proved restrict-only policy is stronger than any of the surveyed local-first systems.
- **Where VC grants are weaker:**
  - Size: JSON plus JCS and composite PQ signatures will be the largest format here.
  - Concurrent multi-admin revocation: owner-canonical ordering avoids the problem rather than solving it. That is fine for a personal store, weak for shared team spaces.
  - Attenuation expressiveness versus Biscuit Datalog.
  - No built-in group-key agreement tied to the grant graph.
- **Credenza's bitemporal store directly addresses Keyhive's stated weakness T5** (old versus back-dated operations look identical). An owner-canonical transaction time plus a valid time distinguishes "recorded late" from "claimed early". This is a defensible differentiator worth stating explicitly.
- **Keyhive's "revocation adds a fact, never deletes" matches Credenza's never-forget store.** Both conflict with GDPR-style erasure. Credenza's crypto-shredding is a differentiator that Keyhive, Jazz and p2panda do not advertise.

### Gaps
- No byte-level size measurements for UCAN 1.0 or Biscuit tokens were found to compare against a concrete VC grant. A measurement on Credenza's own grants is needed.
- The p2panda concurrent-revocation resolution rule (for example, seniority or a strong-removal approach) was not read in full.

## What features do these stacks have that a DWN-like store typically lacks?

### Takeaway
The recurring features missing from DWN-style stores are:
- causally ordered, CRDT-convergent permission state;
- group key agreement bound to the permission graph (BeeKEM);
- blind relays that sync ciphertext only to authorized pullers;
- bandwidth-efficient set reconciliation (RIBLT, range-based);
- privacy-preserving interest overlap (Willow PIO);
- area-scoped partial sync and capabilities (subspace × path × time);
- "who has access to what" introspection APIs.

### Cited Findings
- Causal ordering of permission changes, plus a CRDT authorization state with convergence in any delivery order — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md); [p2panda access control CRDT](https://p2panda.org/2025/08/27/notes-convergent-access-control-crdt.html)
- Group encryption tied to capabilities: Read and above become BeeKEM leaves, so readership changes drive tree adds and removes, each citing its certificate. "A Relay-only sync server can evaluate the graph without holding a decryption key" — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- Staged authorized sync (membership graph, then document set, then CGKA ops and content), Sedimentree chunking of encrypted history for blind servers, and RIBLT set reconciliation that scales with the difference — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/)
- Read capabilities enforced at the replication layer and write capabilities enforced in the data model. Capabilities are scoped to areas (subspace, path prefix, time range) — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- Owned and communal namespace choice, so owners can moderate and overwrite — [Meadowcap spec](https://willowprotocol.org/specs/meadowcap/index.html)
- Access-level tier "Pull" (p2panda) and "Relay" (Keyhive): permission to store and forward ciphertext without read — [p2panda access control](https://p2panda.org/2025/07/28/access-control.html); [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md)
- An access-introspection API ("querying who has access to what") in ARK — [Automerge August '26](https://automerge.org/blog/2026-august/)
- Third-party attestation blocks inside a capability token (Biscuit), for example an identity provider or policy service co-signing a constraint — [Biscuit spec](https://doc.biscuitsec.org/reference/specifications)
- UCAN Invocation as a distinct signed object from Delegation, plus Promise and pipelining — [ucan-wg/spec](https://github.com/ucan-wg/spec); [UCAN WG GitHub](https://github.com/ucan-wg)
- Hybrid PQ transport (X25519MLKEM768) already deployed on Keyhive sync servers — [Keyhive notebook](https://www.inkandswitch.com/keyhive/notebook/)

### Inferences
Feature-list candidates for Credenza:
- **Relay/Pull permission level.** TSP intermediaries hold and forward ciphertext without read rights, and this is encoded as a grant level so blind relays are first-class.
- **Group key agreement driven by grants.** When a read grant is issued or revoked, rotate or derive keys automatically (a CGKA or a simpler sender-keys design). Pair it with crypto-shredding so revocation can also cut off old ciphertext, which Jazz cannot do.
- **Area-style grants.** Make the Meadowcap subspace × path-prefix × time-range model a first-class grant constraint. Its containment check is trivially monotone and easy to prove restrict-only in Lean.
- **Explicit Invocation objects** (UCAN-style), separate from grants. These are the audit record of each agent action, which the bitemporal store keeps forever.
- **Set reconciliation for partial replication** (RIBLT or range-based), scoped by grant area.
- **"Who can access X" and "what can agent Y do" query API**, as ARK offers.
- **Intent-hash gating for agent actions** (the Keyhive/ATProto pattern): an agent records the hash of the exact content it is authorized to publish, and execution fails on mismatch.
- **Edge interop adapters** that accept or emit UCAN 1.0 and Biscuit so agent frameworks already using them can consume Credenza grants.

### Gaps
- Willow's sync protocol (WGPS) details, such as 3D range-based set reconciliation and private area intersection mechanics, were not fetched. My recollection is that WGPS uses range-based reconciliation over 3D areas, but this is unverified here.
- Earthstar's 2026 production status beyond "v11 beta" was not found.

## What is the state of the art in formally verified authorization, and how does Credenza compare?

### Takeaway
AWS Cedar remains the reference for proof-gated authorization: Lean models, a proven authorizer, validator soundness, and a symbolic compiler proven sound and complete. In the local-first and capability space, the only mechanized work found is a 2026 KIT paper using Verus on a simplified capability RDT. It explicitly targets Keyhive and Matrix as future work. No machine-checked proofs exist for UCAN, Biscuit, Meadowcap, Keyhive's capability graph, Zanzibar, OpenFGA or SpiceDB. Credenza's Lean 4 authorization core is therefore unusual and arguably first-of-kind for a decentralized delegation-chain model.

### Cited Findings
- Cedar has a Lean model about a tenth the size of the Rust engine. Proofs gate releases, and the team ported from Dafny to Lean for large meta-theory — [lean-lang.org Cedar](https://lean-lang.org/use-cases/cedar/); [Cedar RFC 0032](https://github.com/cedar-policy/rfcs/blob/main/text/0032-port-formalization-to-lean.md)
- Proved properties include forbid-overrides-permit, default deny, validator soundness and termination. The validator soundness proof is 4,686 lines and took 18 person-days. Differential testing against the Lean model covers what is not proven — [How We Built Cedar (arXiv 2407.01688)](https://arxiv.org/pdf/2407.01688); [Cedar security docs](https://docs.cedarpolicy.com/other/security.html); [AWS blog](https://aws.amazon.com/blogs/opensource/lean-into-verified-software-development/)
- The Cedar Symbolic Compiler ships with Lean soundness and completeness proofs and powers Cedar Analysis — [Cedar Analysis blog](https://aws.amazon.com/blogs/opensource/introducing-cedar-analysis-open-source-tools-for-verifying-authorization-policies/)
- "Towards System-Oriented Formal Verification of Local-First Access Control" (Jacob, Stuber, Hartenstein, KIT; arXiv 2604.23560, April 2026):
  - Notes that Matrix and Keyhive pair informal specifications with unverified reference implementations.
  - Builds a semantics specification of a capability-based access-control RDT and a simplified verified algorithm in Rust and Verus.
  - Scaling to Keyhive or Matrix complexity is "future work".

  — [arXiv 2604.23560](https://arxiv.org/abs/2604.23560)
- The Keyhive design doc lists properties (convergence, offline operation, least authority) but gives no proofs — [convergent_capabilities.md](https://github.com/inkandswitch/keyhive/blob/main/design/convergent_capabilities.md). BeeKEM has a formal security treatment ("cross-fork security") in a guest post — [Keyhive notebook, entry 06](https://www.inkandswitch.com/keyhive/notebook/)
- Macaroons have a cryptographic formal analysis and an authorization-logic formalization, but neither is mechanized — [NYU TR2013-962](https://cs.nyu.edu/media/publications/TR2013-962.pdf); [NDSS macaroons](https://www.ndss-symposium.org/wp-content/uploads/2017/09/04_3_1.pdf)
- UseCON usage control was model-checked in TLA+, bounded to 12 uses — [arXiv 1806.09848](https://arxiv.org/pdf/1806.09848)

### Inferences
- Credenza's methodology already mirrors Cedar's: a Lean model, a Rust refinement, and a differential oracle (`crates/cz-oracle`). Positioning: "Cedar-grade verification for decentralized, user-held delegation chains". No competitor can claim that.
- Natural next proof targets, suggested by the competitors' open problems:
  - convergence or order-independence of revocation (Keyhive asserts it without proof);
  - the cascade-completeness theorem (revoking X removes every grant whose authority depends on X);
  - an area-containment monotonicity theorem, if Meadowcap-style areas are adopted.
- The KIT group is a natural academic collaborator or citation.

### Gaps
- I did not find whether Cedar's 2026 work added new proofs beyond those listed. The AWS posts are about 1.5–2.7 years old.
- No formal verification work for OpenFGA, SpiceDB or Zanzibar was found. That is absence of evidence from one search, not proof of absence.

## Which of these have AI-agent integrations (MCP, agent sync, agent permissions)?

### Takeaway
None of the local-first capability stacks has first-class agent support. Jazz's MCP server serves docs only, Keyhive's notebook does not mention agents, and Willow and p2panda show nothing. Agent authorization in 2026 is dominated by centralized engines (OpenFGA's agent and MCP modeling guides, Cerbos as an MCP PDP), plus token research (AIP using chained Biscuits for multi-hop MCP/A2A delegation). MCP itself relies on OAuth 2.1. This is an open lane for a user-owned store with verifiable, attenuable agent grants.

### Cited Findings
- OpenFGA has dedicated docs for modeling agents as principals, RAG filtering, and MCP tool authorization with time-bounded grants via conditions — [OpenFGA agents](https://openfga.dev/docs/modeling/agents); [OpenFGA MCP authorization](https://openfga.dev/docs/modeling/agents/mcp-authorization); [OpenFGA AI agent authorization](https://openfga.dev/docs/use-cases/ai-agent-authorization)
- Cerbos positions itself as a per-tool-call PDP for MCP, with allow or deny plus audit — [Cerbos MCP permissions](https://www.cerbos.dev/blog/mcp-permissions-securing-ai-agent-access-to-tools); [Cerbos MCP authorization](https://cerbos.dev/blog/mcp-authorization). A competitor calls Cerbos' MCP support "emerging" — [WorkOS 2026 roundup](https://workos.com/blog/best-authorization-platforms-ai-agent-permissions-2026)
- SpiceDB appears mostly in comparisons as a ReBAC engine able to express MCP data-plane authorization — [CAIPE PDP feasibility](https://cnoe-io.github.io/ai-platform-engineering/docs/security/rbac/feasibility-pdp-options)
- The AIP paper (arXiv 2603.24775) proposes compact JWTs for single-hop MCP and chained Biscuit "IBCTs" for multi-hop delegation with provenance. It states that MCP adopted OAuth 2.1 as an optional authorization layer and cites a scan finding missing authentication across about 2,000 MCP servers — [AIP arXiv 2603.24775](https://arxiv.org/pdf/2603.24775)
- A secondary blog claims OpenAI's Codex CLI uses Biscuit tokens for agent identity behind a `use_agent_identity` flag, without subagent delegation yet. This is unverified against primary OpenAI sources — [Codex CLI agent identity blog](https://codex.danielvaughan.com/2026/04/11/codex-cli-agent-identity-biscuit-tokens/)
- AID-Guard (arXiv 2608.21159) studies stateful authorization for delegated agent effects, with only an informal proof sketch — [AID-Guard](https://arxiv.org/pdf/2608.21159)
- Jazz has an MCP server for docs, and a community MCP server offers data CRUD and sync — [Jazz MCP docs](https://classic.jazz.tools/docs/react/tooling-and-resources/mcp-server); [Glama jazz-mcp-server](https://glama.ai/mcp/servers/bensleveritt/jazz-mcp-server)
- The Keyhive + ATProto governed-publishing prototype (grant-gated, intent-hash-checked publishing) is the closest local-first analogue to agent action gating — [Automerge August '26](https://automerge.org/blog/2026-august/)
- Local-First Conf 2026 (Berlin, July 12–14) organizers noted that "LLM-assisted coding and AI agents are the loudest things in the room" — [Kleppmann LoFi Conf 2026 post](https://martin.kleppmann.com/2026/07/12/local-first-conf.html); [LoFi newsletter](https://buttondown.com/local-first/archive/talk-recordings-and-photos-for-2026/)

### Inferences
- Credenza's agent pitch fills a gap no one occupies yet. It combines four things:
  - user-held, offline-verifiable, attenuable grants (like UCAN or Biscuit);
  - a store that enforces them for partial replication to agents (as Keyhive or Willow do for humans);
  - a permanent bitemporal audit of agent invocations;
  - proofs (as Cedar has, centrally).
- Practical additions:
  - An MCP server or gateway that presents a Credenza grant chain per tool call, with per-invocation records.
  - Short-lived, area-scoped agent sub-grants minted by the user's agent and auto-expiring (the Meadowcap expiry-as-revocation pattern), so that cascade revocation is rarely needed.
  - Intent-hash gating for consequential actions.
  - An OAuth 2.1 / RFC 8693 token-exchange bridge so standard MCP clients work unchanged.

### Gaps
- No primary-source confirmation of OpenAI using Biscuit was found.
- The Local-First Conf 2026 full program was not retrieved, so agent-specific talks there are unknown.
- Fission (original UCAN and WNFS authors) was not researched. Its legacy and status, believed wound down around 2024, are unverified here.
- Ditto's own permission documentation and any agent features were not checked.
- No current-version (non-classic) Jazz permission docs could be fetched.
