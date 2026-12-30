# DWN and DID-native data stores / mailboxes: state of the market (as of 2026-12-20)

Scope: the DIF Decentralized Web Node (DWN) and its successors and forks, plus adjacent DID-native storage and messaging (EDV/SDS, DIDComm mediators, KERI/KERIA, ToIP TSP, Solid/MyData/EUDI), and how agent-friendly each one is. The notes feed a competitive analysis for Credenza, a TSP-native DWN replacement. Research budget: about 20 tool calls. Anything not checked directly is listed under Gaps.

## 1. Status of the DIF DWN spec and reference implementations after the TBD/Web5 wind-down

### Takeaway
The DIF DWN reference implementation has effectively stopped. The last commit to `decentralized-identity/dwn-sdk-js` main is dated **2024-10-23**, and the spec is still an unfinished "Draft" with TODO sections. No v1.0 exists. Enbox (enboxorg) is the only visible active successor: a Bun/TypeScript monorepo that consolidates dwn-sdk-js, dwn-server, dwn-sql-store and web5-js. It describes itself as a "Research Preview -- Not Production Ready", is not accepting outside contributions, and has a very small community (11 stars).

### Cited Findings
- **Wind-down.** A secondary source reports that Block announced TBD's wind-down on 12 Nov 2024 and donated the Web5 components (DWN specs, did:dht, SDKs) to DIF. I have not checked this against a primary Block or DIF announcement. — [Jamie's Substack "Web5, Dead or Alive?"](https://torovictorioso.substack.com/p/web5-dead-or-alive)
- **Repo activity.** The most recent commit on `dwn-sdk-js` main is 2024-10-23 (LiranCohen, "update version for new release (#828)", and "Add DidWeb as a default resolver method (#827)"). The other recent commits are Hacktoberfest typo and test-coverage PRs from Oct 2024. — [GitHub commits](https://github.com/decentralized-identity/dwn-sdk-js/commits/main)
- **Repo metrics.** 551 commits, 319 stars, 98 forks, 42 open issues, 3 PRs, no GitHub Releases. Not archived. The README calls the spec "in a draft state and very much so a WIP" and says the implementation "does not include all interfaces described in the DWN spec". — [GitHub repo](https://github.com/decentralized-identity/dwn-sdk-js)
- **npm.** The latest version of `@tbd54566975/dwn-sdk-js` is 0.5.2, last published "a year ago" in the snapshot; snapshots disagree on the exact date. Socket flags the release cadence as unhealthy. — [npm](https://www.npmjs.com/package/@tbd54566975/dwn-sdk-js); [Socket](https://socket.dev/npm/package/@tbd54566975/dwn-sdk-js)
- **Spec status.**
  - "Draft", under the DIF Secure Data Storage WG. The only previous version listed is "0.0.1-predraft".
  - Chairs: Andor Kesselman and Liran Cohen. Editors: Daniel Buchner (Block) and Tobias Looker (Mattr).
  - Records Subscribe, Permissions request/grant/revocation and Computed Context IDs are still TODO.
  - The Messages section warns: "All references to this section are out of date and will need to be updated."
  - Sync is mentioned but not specified.

  — [DIF DWN spec](https://identity.foundation/decentralized-web-node/spec/)
- **Spec design (for the comparison).**
  - Messages carry a descriptor plus a JWS whose `kid` is a DID URL. Messages are DAG-CBOR encoded and record IDs are CIDs.
  - Interfaces: Records (Read/Query/Write/Delete), Protocols (Configure/Query) with `who/can/of` rules, and Permissions as a protocol at `tbd.website/dwn/permissions`.
  - Encryption uses a per-message symmetric key wrapped to recipients through HKDF key derivation along `protocolPath`/`protocolContext`. Suites: ECIES-ES256K+AES-CTR, X25519+AES-GCM/XSalsa20-Poly1305. No PQ suite.
  - Transport is implicit HTTPS service endpoints.

  — [DIF DWN spec](https://identity.foundation/decentralized-web-node/spec/)
- **Enbox scope.**
  - Bun/TypeScript monorepo that "consolidates packages" from the DIF org: dwn-sdk-js, dwn-server, dwn-sql-store, web5-js. 14 packages: `@enbox/api`, auth, browser, CLI, modules/codegen, agent, dids, crypto, common, `@enbox/dwn-sdk-js`, dwn-clients, dwn-server, SQL store. A separate `@enbox/dwn-relay` repo.
  - 1,212 commits but 11 stars, 3 forks, 144 issues. Apache-2.0.
  - "Research Preview -- Not Production Ready", not externally audited, "not accepting external contributions while core APIs are changing".

  — [enboxorg/enbox](https://github.com/enboxorg/enbox)
- **Enbox features.**
  - Live and durable DWN sync over HTTP/WebSocket.
  - Local vault for identity material.
  - "Modules" with portable record schemas and access rules; they appear to rename and repackage DWN protocols.
  - `encryptionRequired` module types encrypt to the tenant's key-agreement key.
  - The README does not mention MCP or AI.

  — [enboxorg/enbox](https://github.com/enboxorg/enbox)
- **Enbox hosting.** `@enbox/dwn-server` is multi-tenant with SQLite, PostgreSQL, MySQL and LevelDB backends. Enbox provides public DWN endpoints for development and tells production apps to self-host. — [Enbox docs: dwn-server](https://enbox-docs.pages.dev/docs/packages/dwn-server); [Enbox docs: hosting](https://enbox-docs.pages.dev/docs/guides/hosting)
- **Small forks.** Several scoped npm forks exist (for example `fork-of-dwn-sdk-js`, `@aneesha_0/dwn-sdk`), which points to scattered hobby forks rather than a maintained fork. — [advisory listing](https://advisory-frontend.vercel.app/advisory/npm-package/fork-of-dwn-sdk-js); [npm @aneesha_0/dwn-sdk](https://www.npmjs.com/package/@aneesha_0/dwn-sdk)

### Inferences
- The upstream DWN line is dormant: no commits for about 26 months, and the spec is stuck at pre-1.0 draft. DIF holds the IP but there is no active editor push.
- Enbox is the de facto continuation, but it is a single-org research preview that is closed to contributions. It is not a community standard effort.
- No organisation is shipping a production DWN today.
- For Credenza, the "DWN replacement" space is open. The main incumbent is the conceptual model (protocols, grants, sync) that DWN developers already know, not a live product.
- Enbox's renaming of protocols to "modules", and its codegen, suggest that developer experience around protocol definitions was a pain point.

### Gaps
- I did not confirm the current state of `web5-js` and `dwn-server` (last commit and archived status) directly. They are probably similarly dormant, but this is unverified.
- I found no DIF blog post or WG minutes on a 2025–2026 DWN spec roadmap.
- I found no primary Block or DIF announcement of the donation.
- Enbox's latest commit and release dates were not shown on the repo page, and I could not identify who is behind enboxorg.

## 2. Known criticisms and limits of DWN: lessons practitioners cite

### Takeaway
The published criticism is mostly from 2022–2024 and centres on four things:
- The trust model: the DWN operator enforces access control, and cryptography provides only part of the protection.
- Vagueness about who runs nodes.
- Generic mechanics that leave the real application problems unsolved.
- Abstract value with no clear use case for businesses.

Implementation-level gaps are visible in the spec itself: permissions/grants and sync are unspecified, subscribe is TODO, and there is no PQ suite.

### Cited Findings
- **Node trust and node provenance.** Eric Rescorla's review: the system "depends on trusting the DWN... the primary security and privacy protections are provided by the DWN doing access control", and the spec is vague on where DWNs come from. — [Educated Guesswork, "First impressions of Web5"](https://educatedguesswork.org/posts/web5-first-impressions/)
- **Generic mechanics.** The specs "almost exclusively focus on those generic mechanics, leaving the real problems unsolved". — [Medium, "My thoughts on Web5"](https://medium.com/on-top-of-ruins/my-thoughts-on-web5-7ef57f4f226f)
- **Hidden centralisation.** Centralised dependencies could end up concentrating power. — [LibreServer blog](https://blog.libreserver.org/thoughts-on-web5)
- **Too abstract for business.** For businesses, the concepts "might seem too abstract without clear real-world use cases". — [LexTech Institute](https://www.lextechinstitute.ch/web5-the-future-of-the-web/?lang=en)
- **Web5 as history.** A 2026 explainer treats Web5 as a historical proposal rather than a live ecosystem. — [CryptoAdventure, "What is Web5"](https://cryptoadventure.com/what-is-web5/)
- **Spec-level gaps.** Permissions request/grant/revocation, Records Subscribe and sync are TODO or unspecified, and the message section is out of date. — [DIF DWN spec](https://identity.foundation/decentralized-web-node/spec/)
- **Implementation incomplete.** The reference implementation does not cover all spec interfaces. — [dwn-sdk-js README](https://github.com/decentralized-identity/dwn-sdk-js)

### Inferences
Possible lessons for Credenza:
- Make enforcement verifiable rather than operator-trusted. Grants as VCs plus a proven authorization core directly answers Rescorla's critique; client-side encryption should be the default, not opt-in.
- Fully specify grants, revocation and sync before 1.0.
- Ship opinionated vertical use cases (agent mailbox, agent memory, delegated tool access) instead of only generic records.
- Make node hosting and discovery concrete.
- Avoid being tied to a single company's sponsorship.

### Gaps
- I found no formal post-mortem from TBD or Block.
- I found no practitioner benchmarks of DWN performance or scale (query latency, sync cost).
- I found no Hacker News threads with technical lessons within budget.

## 3. Adjacent DID-native data and messaging stacks in 2025–2026

### Takeaway
- **TSP** is the momentum story of late 2026. TSP 1.0 was approved on 2026-10-30, and the Rust SDK (OWF Labs) reached v0.17.0 on 2026-12-11 with PQ VIDs. It has explicit AI-agent framing (TEA, TMCP/TA2A).
- **DIDComm mediators** (Credo, Indicio) are maintained but mostly v1/Aries-centric.
- **KERI/vLEI** is gaining institutional traction through GLEIF and Veridian.

None of these offers a DWN-style queryable personal data store with protocol-scoped records. They cover transport and identity, not storage. That is the gap Credenza targets.

### Cited Findings
**ToIP TSP**
- **Approval.** TSP 1.0 was formally approved by the ToIP Technology Stack WG on 2026-10-30 (blog by Wenjing Chu, 2026-11-04).
- **Design.**
  - Addressing by VIDs (for example did:webvh).
  - Signed and encrypted compact envelope.
  - Routed and nested modes and intermediaries for metadata privacy.
  - Hybrid ML-KEM-768+X25519 encryption and ML-DSA-65 signatures.
  - CESR encoding; transport-independent (HTTP/TCP/QUIC).
- **Speed claim.** About 3x faster than JOSE for a 1 MB payload.

  — [LF Decentralized Trust blog](https://www.lfdecentralizedtrust.org/blog/tsp-1.0-a-trust-layer-for-the-age-of-ai-agents)
- **Size claim.** Affinidi is quoted saying "In a complex network TSP is an order of magnitude smaller than DIDComm". This is a vendor claim, not a benchmark. — [same](https://www.lfdecentralizedtrust.org/blog/tsp-1.0-a-trust-layer-for-the-age-of-ai-agents)
- **Implementations.** The reference TSP SDK (Rust, with Python and JS bindings) lives at OWF Labs. Affinidi has independent `affinidi-tsp` (Rust) and `affinidi_tsp` (Dart) libraries. — [same](https://www.lfdecentralizedtrust.org/blog/tsp-1.0-a-trust-layer-for-the-age-of-ai-agents)
- **Deployments.** First Person Project and the ToIP/DIF Decentralized Trust Graph WG (proof of personhood); the Linux kernel developer community via OpenVTC (Linux Plumbers, Prague, Oct 2026). — [same](https://www.lfdecentralizedtrust.org/blog/tsp-1.0-a-trust-layer-for-the-age-of-ai-agents)
- **Spec page.** The spec page shows "Release 1.0". Older ToIP deliverables pages still show the April 2024 Implementers Draft. — [TSP spec](https://trustoverip.github.io/tswg-tsp-specification/); [ToIP deliverables](https://trustoverip.org/our-work/deliverables/)
- **SDK release history** (years inferred from PR dates; the release page shows only day and month):

  | Version | Date | Changes |
  |---|---|---|
  | v0.8.1 | 23 Jun (2025) | did:webvh support |
  | v0.8.2 | 30 Sep (2025) | Experimental PQC, ML-DSA, Python bindings |
  | v0.10.0 | 08 Sep 2026 | Rev 3, CESR 2.0, standards-track HPKE, PQC, full nested/routed/intermediary, Relationship Forming Protocol. Does not interoperate with Rev 2. |
  | v0.11.0 | 09 Sep 2026 | Wire YTSP-AAC; MLKEM768-X25519 registered as HPKE KEM 0x647a; published as `tsp_sdk` 0.11.0 |
  | v0.12.0 | 19 Sep 2026 | Keys behind a "secure area" abstraction; did:webvh log building and witnessing moved into the SDK |
  | v0.13.0 | 22 Sep 2026 | GCP KMS and the hosting client moved out to a separate vidsvc repo |
  | v0.14.0 | 23 Sep 2026 | Rev 3 errata |
  | v0.17.0 | 11 Dec 2026 (latest) | PQ VIDs with key types chosen per VID; did:webvh with ML-DSA-65; new `tsp_webvh` crate; breaking API changes |

  — [tsp releases](https://github.com/openwallet-foundation-labs/tsp/releases); [PR #375](https://github.com/openwallet-foundation-labs/tsp/pull/375); [PR #376](https://github.com/openwallet-foundation-labs/tsp/pull/376); [v0.14.0](https://github.com/openwallet-foundation-labs/tsp/releases/tag/v0.14.0)
- **Protocol v1.0 in the SDK.** PR #382 "Vid sndr mandatory v1.0" (merged about 2026-10-22) moves to protocol v1.0, wire YTSP-BAA, and makes the sender VID mandatory in confidential payloads. — [PR #382](https://github.com/openwallet-foundation-labs/tsp/pull/382)

**Affinidi (commercial TSP and DIDComm)**
- **Agent Gateway.** Supports TSP; the platform page lists Rev2 and the homepage lists Rev3. Affinidi claims the "first production TSP integration in the wild" (vendor claim). — [Affinidi cross-org agent trust](https://www.affinidi.com/solutions/cross-org-agent-trust); [Affinidi platform](https://www.affinidi.com/platform)
- **CardInfoLink deployment.** Agent Gateway is in production with CardInfoLink on the Agenzo agentic-commerce platform (June 2026 press release). — [PRNewswire](https://www.prnewswire.com/apac/news-releases/affinidi-and-cardinfolink-put-the-missing-trust-layer-for-ai-agents-into-production-302804483.html)
- **TENON.** Affinidi and Terminal 3 announced TENON, a public trust layer for AI agents, starting with financial services. — [TechNode](https://technode.global/prnasia/terminal-3-and-affinidi-partner-to-launch-tenon-a-public-trust-layer-to-verify-and-secure-ai-agents/)
- **Meeting Place SDK.** Lets humans and agents discover and message each other using DIDs as identity and endpoint (H2H Connect app, Feb 2026). It reportedly supports DIDComm and Matrix transports; the transport claim is from LinkedIn only. — [Affinidi H2H case study](https://www.affinidi.com/case-studies/h2h-trusted-messaging)

**DIDComm mediators**
- **Credo mediator (OWF).** `didcomm-mediator-credo` is an "easy to set-up Aries and DIDComm v1 mediator built on Credo". Pickup V2 is recommended. — [GitHub](https://github.com/openwallet-foundation/didcomm-mediator-credo)
- **Credo pre-release.** Credo 0.8.0 pre-releases (Oct 2026) are still fixing DIDComm v2 public-DID decryption, which shows v2 support is still maturing. — [verana-labs/vs-agent PR #812](https://github.com/verana-labs/vs-agent/pull/812)
- **Indicio.** Runs a public cloud mediator that requires DID Exchange 1.0 and Coordinate Mediation 1.0. — [Indicio mediator](https://indicio-tech.github.io/mediator/)
- **Indicio whitepaper (Sept 2026).** Pitches mediators as store-and-forward for offline agents. It cites a survey finding that 46% of teams use shared API keys for agent-to-agent authentication. — [Indicio whitepaper PDF](https://indicio.tech/wp-content/uploads/2026/09/Indicio_Identity_and_the_Agentic_Web_Sept8_26.pdf)

**KERI / KERIA / ACDC / vLEI**
- **Veridian qualified.** GLEIF qualified Veridian (a Swiss spin-out of the Cardano Foundation) as a Qualified vLEI Issuer on 2026-12-01. Issuance into the Veridian Wallet is not yet live. Veridian plans to license the platform to other QVIs and LEI issuers from 2027. — [FinTech Futures/ffnews](https://ffnews.com/news/gleif-veridian-simplify-onboarding-and-strengthen-organizational-identity-v-5810e14f); [Finadium](https://finadium.com/cardano-spin-out-veridian-qualifies-as-wallet-based-vlei-issuer/)
- **vLEI for AI agents.** On 2026-12-03 the Cardano Foundation pitched vLEI as identity for accountable AI agents: which organisation an agent represents and what authority it holds. — [CryptoBriefing](https://cryptobriefing.com/cardano-foundation-vlei-ai-agents/)
- **Veridian stack.**
  - Veridian maintains a KERIA fork ("KERI Agent in the cloud"), active in Dec 2026. — [veridian-id GitHub](https://github.com/veridian-id)
  - Its IIW PoC used KERI, SignifyTS and KERIA for smart-card wallet recovery. — [Veridian blog](https://veridian.id/blog/smart-card-wallet-recovery)
  - EIC 2026 talk: "Beyond the Bearer Token: Veridian for IoT, OT & Smart Infrastructure". — [KuppingerCole](https://www.kuppingercole.com/watch/beyond-the-bearer-token-eic26)

**DIF agent work**
- **Trusted AI Agents WG.** Chaired by Nicola Gallo, Andor Kesselman and Dmitri Zagidulin. It works on a taxonomy of delegation mechanisms and on agentic-authority use cases. — [LFDT/DIF announcement](https://www.lfdecentralizedtrust.org/blog/toip-and-dif-announce-three-new-working-groups-for-trust-in-the-age-of-ai); [DIF newsletter #55](https://blog.identity.foundation/dif-newsletter-55/)
- **KYA-OS.** Formerly MCP-I, contributed by Vouched. Now developed in a TAAWG task force. — [DIF blog](https://blog.identity.foundation/why-dif-said-yes-to-mcp-i/)
- **2026 agendas.** Items include a KYA-OS and delegated-authority update and an AAuth permissioning demo for auditable agent delegations. — [TAAWG agenda](https://github.com/decentralized-identity/trusted-ai-agents/blob/main/agenda/cross-work-stream/agenda.md); [TAAWG 2026 notes](https://hackmd.io/@dif-interop/SJWKgU6aWx)

### Inferences
- **TSP is the transport to bet on.** Spec 1.0 is final, a reference SDK exists, there is a commercial implementer (Affinidi) and an AI-agent profile is underway. This supports Credenza's choice of TSP-native transport.
- **SDK churn is a real risk.** The SDK broke wire compatibility several times in 2026 (Rev2→Rev3, YTSP-ABA→AAC→BAA). Credenza should pin a protocol version and track `tsp_sdk` closely.
- **Credenza's PQ choice matches the standard.** The TSP SDK's move to per-VID PQ key types and ML-DSA-65 did:webvh matches Credenza's hybrid-PQ stance. Credenza can align its algorithm IDs (MLKEM768-X25519 / KEM 0x647a; ML-DSA-65) for interop.
- **None of TSP, DIDComm or KERIA provides a policy-governed record store.** Each is messaging or identity only. Credenza's differentiation is "the store and mailbox that sits behind a TSP VID", which DWN tried to be and nobody now offers.
- **vLEI is complementary.** It gives organisational authority for agents. Credenza could accept vLEI/ACDC as a grant issuer or root of authority.

### Gaps
- **Encrypted Data Vaults / DIF SDS WG.** I found no 2025–2026 activity data. EDV's last known status (a 2020–2022 era draft) is unverified here.
- **Stacks Gaia storage.** Not researched within budget. Note that the "Gaia" in the MCP search results is an unrelated decentralized AI-node project (gaianet), not Stacks Gaia. — [dev.to Gaia MCP](https://dev.to/tobysolutions/run-a-decentralized-mcp-application-with-gaia-70h)
- **Veramo and SICPA.** I found no 2025–2026 status for Veramo DIDComm or the SICPA didcomm-rust mediator.
- **Affinidi Meeting Place mediator.** No mediator architecture details found.
- **TSP SDK bindings.** I did not confirm `tsp_sdk` on crates.io beyond the release-note statement, or the exact JS bindings status.

## 4. EU context: EUDI Wallet / ARF storage and personal data spaces

### Takeaway
- **EUDI Wallet.** Each Member State must offer one by end-2026, and public services must accept it for identification by end-2026. It is a credential wallet, not a general-purpose data store.
- **Solid/Inrupt.** The most active "personal data store" brand, explicitly repositioning as a data layer for agentic AI.
- **MyData operators and Solid.** Appear in pilots (for example a Vinnova-funded diabetes pilot combining wallet agents and Solid pods).

### Cited Findings
- **EUDI deadlines.** Each Member State must offer at least one EUDI wallet by 2026. Public service providers must accept it for identification by the end of 2026. MyData frames success as an ecosystem problem more than a technical one. — [MyData report (Feb 2025)](https://mydata.org/wp-content/uploads/2025/02/ENG-202502-EUDI-wallets-challenges-and-opportunities-for-public-sector.pdf); [EU Digital Identity Wallet Home](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/694487738/EU+Digital+Identity+Wallet+Home)
- **Solid for agentic AI.** Solid is positioned as a data storage layer for agentic AI, and Inrupt is building a personal agentic-AI product on Solid (EDM Council webinar Q&A, July 2026). — [EDM Council PDF](https://edmcouncil.org/wp-content/uploads/2026/08/EDMWebinar_Solid-and-ODI_Q-and-A_20260714.pdf)
- **Research on pods and AI.** A 2025 paper proposes a TEE between Solid pods and AI services. A USPTO patent covers agents acting for pod owners. — [OpenReview](https://openreview.net/forum?id=2BYESPERxb); [USPTO patent 12223090](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/12223090)
- **Swedish pilot.** A Vinnova-funded pilot connects wallet agents to Solid pods on MyData Operator infrastructure. — [decentralised-dataexchange GitHub](https://github.com/decentralised-dataexchange)
- **Analyst framing.** KuppingerCole (Dec 2026) treats agent identities, scoped authority and approval thresholds as the key issues alongside the EUDI wallet. — [KuppingerCole event](https://www.kuppingercole.com/events/2026/12/wallets-credentials-payments)

### Inferences
- The EUDI wallet will normalise holder-held credentials (SD-JWT VC and mdoc) across the EU in 2026–2027, but it does not provide a programmable, policy-governed data node or agent mailbox.
- Credenza can position itself as complementary: the agent-accessible store and mailbox that accepts EUDI-issued credentials as grant evidence.
- Solid/Inrupt is the most direct "personal data store for agents" competitor in Europe. Its access model (Solid-OIDC/ACP/WAC) is not DID/VC-native and not PQ.

### Gaps
- I did not verify the ARF's current text on wallet-side data storage, or whether any Member State wallet adds delegation or agent features.
- Gaia-X personal data spaces: no 2026 data gathered.
- I found no current figures on how many Member State wallets are live.

## 5. Which of these explicitly target AI agents

### Takeaway
- **Explicitly agent-focused in 2026:**
  - TSP (TEA profile; TMCP/TA2A running MCP and A2A over TSP).
  - Affinidi (Agent Gateway, Meeting Place, TENON).
  - DIF TAAWG (KYA-OS, ex-MCP-I; delegation taxonomy).
  - Indicio (mediators as agent mailboxes).
  - Veridian/Cardano (vLEI for agent authority).
  - Inrupt (Solid for agentic AI).
- **Not agent-focused:** neither DWN line (upstream dwn-sdk-js or Enbox) has any MCP or AI integration.

I found no project offering a "DWN for agents" that combines a DID-native policy-governed store, a mailbox, delegated grants and an MCP surface. This looks like an open niche for Credenza.

### Cited Findings
- **TSP agent profile.** TEA (Trust Enabled AI Agents) is a draft in the ToIP AI and Human Trust WG.
  - It makes each agent a TSP endpoint with a durable identity.
  - Delegated responsibility traces back to an accountable person or organisation.
  - Operating bounds are enforced outside the model.
  - It integrates with MCP and A2A.

  — [LFDT TSP 1.0 blog](https://www.lfdecentralizedtrust.org/blog/tsp-1.0-a-trust-layer-for-the-age-of-ai-agents)
- **TMCP/TA2A.** An LFDT paper titled "TMCP TA2A: Running AI Agent Protocols over TSP" exists; I saw the title in search results but did not read it. — [LFDT PDF](https://www.lfdecentralizedtrust.org/hubfs/TMCP_TA2A_%20Running%20AI%20Agent%20Protocols%20over%20TSP.pdf?hsLang=en)
- **TSP and AI trust.** A ToIP white paper, "TSP: Strengthening Trust in Human and AI Interactions", exists (from the search summary). — [LFDT blog](https://www.lfdecentralizedtrust.org/blog/how-can-we-trust-what-we-see-online-heres-one-way-forward)
- **DIF delegation work.** KYA-OS (ex-MCP-I) is under the DIF TAAWG, alongside a delegated-authority and AAuth permissioning demo. — [DIF blog](https://blog.identity.foundation/why-dif-said-yes-to-mcp-i/); [TAAWG agenda](https://github.com/decentralized-identity/trusted-ai-agents/blob/main/agenda/cross-work-stream/agenda.md)
- **Affinidi.** Agent Gateway (TSP), the CardInfoLink/Agenzo production deployment, and the TENON public trust layer for agents. — [Affinidi](https://www.affinidi.com/solutions/cross-org-agent-trust); [PRNewswire](https://www.prnewswire.com/apac/news-releases/affinidi-and-cardinfolink-put-the-missing-trust-layer-for-ai-agents-into-production-302804483.html); [TechNode](https://technode.global/prnasia/terminal-3-and-affinidi-partner-to-launch-tenon-a-public-trust-layer-to-verify-and-secure-ai-agents/)
- **Indicio.** Mediators hold messages for offline agents (an agent mailbox pattern). 46% of teams use shared API keys for agent-to-agent authentication. — [Indicio whitepaper](https://indicio.tech/wp-content/uploads/2026/09/Indicio_Identity_and_the_Agentic_Web_Sept8_26.pdf)
- **Veridian / Cardano Foundation.** vLEI as organisational identity and authority for AI agents (Dec 2026). — [CryptoBriefing](https://cryptobriefing.com/cardano-foundation-vlei-ai-agents/)
- **Inrupt / Solid.** A personal agentic-AI product on Solid. — [EDM Council PDF](https://edmcouncil.org/wp-content/uploads/2026/08/EDMWebinar_Solid-and-ODI_Q-and-A_20260714.pdf)
- **DWN lines.** No MCP or AI integration in the Enbox README, and no recent activity on dwn-sdk-js. — [enboxorg/enbox](https://github.com/enboxorg/enbox); [dwn-sdk-js commits](https://github.com/decentralized-identity/dwn-sdk-js/commits/main)
- **"DWN" plus MCP search noise.** Searching for "decentralized web node" with MCP returns only unrelated "decentralized MCP node" projects: Gaia AI nodes, MCP Nexus, AgentMesh. — [dev.to Gaia](https://dev.to/tobysolutions/run-a-decentralized-mcp-application-with-gaia-70h); [MCP Nexus](https://hackmd.io/@ekai/mcp-nexus); [AgentMesh (ETHGlobal)](https://ethglobal.com/showcase/agentmesh-mcps-xxy9e)

### Inferences
**Competitive map:**
- Transport and identity for agents (TSP, DIDComm, KERI/vLEI, Affinidi) is crowded and maturing.
- Delegation semantics (KYA-OS, AAuth, TEA) are being standardised at DIF and ToIP right now.
- A persistent, policy-governed, DID/VID-addressed agent data store and mailbox is essentially unoccupied since DWN went dormant. Solid is the nearest neighbour but is not DID/VC/TSP-native.

**Features Credenza could learn from or add:**
1. A TEA/TMCP-compatible profile: expose the Credenza MCP server over TSP, and accept TEA delegation chains.
2. KYA-OS / MCP-I compatible delegation credentials as one accepted grant format.
3. vLEI/ACDC (organisational authority) as a grant root.
4. Mailbox semantics with store-and-forward for offline agents, as in Indicio-style pickup, but over TSP routed or intermediary mode.
5. did:webvh with ML-DSA-65 VIDs aligned with `tsp_sdk` 0.17.
6. Explicit, fully specified sync and revocation, which were never finished in DWN.
7. Codegen and typed SDKs for protocol definitions (Enbox's "modules" and codegen hint at this need).
8. Benchmarks against JOSE and DIDComm envelopes, following the TSP 1.0 marketing pattern.

**Threats:**
- Affinidi could add storage to Agent Gateway.
- Inrupt's agentic-AI Solid product.
- TAAWG could standardise delegation in a way that does not use VCs-as-grants. Credenza should participate there.

### Gaps
- I did not read the TMCP/TA2A paper or the TEA draft text, so their exact delegation and data models are unknown.
- I found no adoption numbers (users, nodes, messages) for any of these systems.
- I did not check Google A2A or Anthropic MCP spec-level authorization changes in 2026 that might reduce the need for DID-based delegation; that is out of scope for this note.
