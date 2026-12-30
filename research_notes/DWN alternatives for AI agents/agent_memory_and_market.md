# Agent memory/context stores, and the market and regulatory case for user-owned agent data (as of December 2026)

Scope note: 16 web searches and fetches, run on 2026-12-20. Many memory-market figures come from vendor blogs and comparison sites rather than primary announcements. Those are flagged inline. Items not checked against a primary source are marked **[unverified]**, and items older than 2026 are marked **[older]**.

## Q1. Is any agent memory product user-owned and cross-agent, with cryptographic access control? Where is the white space?

### Takeaway
No product found offers all four: user ownership, use across agents and vendors, cryptographic (not dashboard) access control, and verifiable provenance. Mem0/OpenMemory comes closest on "local and cross-client", Zep/Graphiti on "temporal", Cognee and ByteRover on "structured export", and Nillion and NEAR/Phala on "encrypted". Each is strong on one axis only. The open space is a per-person store that is signed, shared by grants, bitemporal and portable, and that many agents can read and write. That is Credenza's thesis.

### Cited Findings

**Mem0 / OpenMemory MCP**
- OpenMemory MCP exposes four MCP tools (`add_memories`, `search_memory`, `list_memories`, `delete_all_memories`). It is "local-first": "All memory is stored on your machine. Nothing goes to the cloud", with "no cloud sync or external storage". It works with Cursor, Claude Desktop, Windsurf, Cline and any MCP client. — [Mem0 blog](https://mem0.ai/blog/introducing-openmemory-mcp) (byline May 13, 2025, "updated Aug 25, 2026" **[older, dates inconsistent on page]**)
- Access control is a dashboard toggle ("control memory access to clients directly from the dashboard"). The page does not mention encryption, audit logs, a permission model or export. — [Mem0 blog](https://mem0.ai/blog/introducing-openmemory-mcp)
- Sources disagree on OpenMemory's current form. One April 2026 review says it was folded into the main mem0ai/mem0 repo. An October 2026 page says OpenMemory is now a hosted MCP service and the local Docker variant is gone **[unverified]**. — [ChatForest review](https://chatforest.com/reviews/mem0-mcp-server/); [agent-infrastructure-landscape](https://mrpeppersdev.github.io/agent-infrastructure-landscape/systems/mem0-security-openmemory--mem0-ai)
- Mem0 traction (vendor-reported via a third party): 41,000 GitHub stars, 14M downloads, 186M API calls per quarter (Q3 2025), "exclusive memory provider for AWS Agent SDK", LoCoMo 68.5%. — [Mnemoverse 2026 landscape](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)
- Mem0 architecture: hybrid vector plus graph on Postgres. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)

**Zep / Graphiti (temporal knowledge graph), compared with Credenza's bitemporal model**
- Graphiti is open source (Apache 2.0) and is the core of Zep's memory layer. — [Graphiti docs (Mintlify)](https://mintlify.com/getzep/graphiti/concepts/temporal-model); [PyPI graphiti-core](https://pypi.org/project/graphiti-core/0.8.7/)
- Each entity edge has `valid_at` and `invalid_at` (real-world validity), `created_at` (ingestion time) and `expired_at` (when the system stopped believing it). That makes it bitemporal on edges. On contradiction, the old edge's `invalid_at` is set to the new fact's `valid_at` and `expired_at` is stamped with the current time, so history is kept rather than deleted. — [Graphiti temporal model](https://mintlify.com/getzep/graphiti/concepts/temporal-model)
- `valid_at` and `invalid_at` are **extracted by an LLM prompt** from episode text, using a per-episode reference timestamp to resolve relative dates. — [Zep blog "Beyond static knowledge graphs"](https://blog.getzep.com/beyond-static-knowledge-graphs/)
- Zep's own blog files `invalid_at` under "Database Transaction Time", which contradicts its docs, where `invalid_at` is valid time and `expired_at` is transaction time. — [Zep blog](https://blog.getzep.com/beyond-static-knowledge-graphs/) vs [Graphiti docs](https://mintlify.com/getzep/graphiti/concepts/temporal-model)
- Zep LoCoMo is reported at about 75% (vendor-reported). — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)

**Letta (MemGPT lineage), Cognee, Supermemory, ByteRover**
- Letta is an agent runtime in which the LLM manages its own memory tiers (the MemGPT design). LoCoMo is reported at 74.0%. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)
- Cognee is enterprise memory on knowledge graphs. It is self-hosted on Postgres and exports a "COGX" archive that keeps structure, attribution and relationships, but no competitor can import it. — [DEV: "I Tested 7 AI Memory Products for Portability"](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm) (Jul 16, 2026)
- ByteRover stores a markdown context tree with git history, and git push/pull moves memory between machines and teammates. It came closest to cross-agent sharing in that test, but no other product reads its format. — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)
- Supermemory is positioned as a consumer and developer "memory engine for agents". — [Supermemory blog](https://supermemory.ai/blog/supermemory-raises-3-million-and-building-the-best-memory-engine-for-llms/)

**Platform memory (OpenAI, Anthropic, Google) and portability**
- Claude rolled out memory import around March 2, 2026, using a copy-paste prompt that pulls memories out of another assistant. Google followed on March 26, 2026 with Gemini import tools (pasted summaries plus ZIP chat history up to 5 GB from ChatGPT or Claude), which are unavailable in the EEA, UK and Switzerland. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026); [Medium: Move your AI memory (2026)](https://medium.com/@adi_leviim/can-you-take-your-ai-memory-with-you-52e882e94321); [memx.app](https://memx.app/blog/can-you-export-your-ai-memory/)
- In the July 2026 portability test:
  - ChatGPT saved memories have no export; the account ZIP covers conversations only.
  - Claude memory exports as a text summary, and there is no structured export out.
  - Gemini Takeout leaves out saved info.
  - Cursor "memories" have no export; only the markdown rules are portable.
  - **None of the 7 products passed "import symmetry"**, meaning a competitor could rebuild the memory, not just the text. — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)
- Sources conflict on whether OpenAI added a JSON memory export in March 2026 **[unverified]**. — [memx.app](https://memx.app/blog/can-you-move-your-ai-memory-between-apps/); [neuraltrust](https://neuraltrust.ai/blog/move-ai-memory-between-chatgpt-claude)
- Cross-vendor imports are one-time snapshots, "not your living profile", and nothing stays in sync afterwards. — [doll.badjoke-lab](https://doll.badjoke-lab.com/notes/ai-memory-portability-continuity/); [memx.app](https://memx.app/blog/can-you-export-your-ai-memory/)
- Platform memory "stores user preferences rather than structured knowledge". ChatGPT memory is Plus/Pro only and not available in the EU/UK, per that source. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)
- There is no neutral memory interchange standard: "several proposals exist, but none has governance or two independent implementations". — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)

**Encrypted and confidential agent data**
- Nillion: nilDB is an encrypted database for private storage and analytics, and nilAI is private inference. It is pitched for personal AI agent data. — [Nillion is open source](https://nillion.com/news/nillion-is-open-source); [Binance Research](https://www.binance.com/research/projects/nillion)
- The Nillion developer site marks the nilDB "legacy cluster" as archived, and I could not confirm what replaced it. — [developer.nillion.com](https://developer.nillion.com/)
- BlindCache, a small community project, is an MCP memory server that secret-shares memories across 3 nilDB nodes and recombines them only on the user's machine. This is the only "MCP memory plus cryptographic storage" example found, and it is not an official product. — [awesome.ecosyste.ms: blindcache](https://awesome.ecosyste.ms/projects/github.com%2Fnikshepsvn%2Fblindcache)
- NEAR AI Cloud (Dec 2025) runs every request in Intel TDX plus NVIDIA Confidential Computing. NEAR said it will expand to "encrypted memory" and is "exploring private portable memory". That is roadmap, not a shipped product. — [NEAR AI blog](https://near.ai/blog/building-next-gen-near-ai-infrastructure-with-tees); [BusinessWire Dec 2025](https://www.businesswire.com/news/home/20251203353584/en)
- NEAR launched IronClaw (Feb 2026), an open-source agent runtime that runs agents inside encrypted enclaves. — [NEAR AI](https://near.ai/introducing-near-ai-cloud-private-chat); [PR Newswire Feb 2026](https://tools.prnewswire.com/en-us/live/20813/release/20260225EN95768)
- Phala Cloud runs agents in TEE confidential VMs and claims 12,783 cumulative agent CVMs (vendor figure). Its TEE SDK underpinned NEAR AI's first TEE infrastructure. — [Phala AI agents](https://phala.com/nl/solutions/ai-agents); [Phala 2025 report](https://phala.com/posts/phala-2025-report)
- Venice is marketed as "privacy AI" in agent ecosystems such as OpenClaw (crypto press only). — [KuCoin news](https://www.kucoin.com/news/flash/privacy-ai-narrative-gains-momentum-as-openclaw-promotes-venice)

### Inferences
- **Graphiti and Credenza share the bitemporal vocabulary but differ in kind.** Graphiti's valid time is *LLM-inferred* from chat text, and its store belongs to the developer's tenant (Zep cloud or self-host). Credenza's valid time comes from *signed records*: credential `validFrom`/`validUntil`, revocation and grant times. That makes "which credentials were valid on 1 March?" a deterministic, provable answer rather than an extraction guess. The pitch is "Graphiti-style point-in-time queries over cryptographically attested facts that the person owns." Credenza can borrow Graphiti's edge model (`valid_at`/`invalid_at`/`created_at`/`expired_at`) as a familiar API shape.
- **Every current memory product is app-centric or developer-centric, not person-centric.** Memory belongs to the agent builder (Mem0, Zep, Letta, Cognee), the model vendor (ChatGPT, Claude, Gemini) or a TEE operator (NEAR, Phala). OpenMemory is local, but its access control is a UI toggle with no signed grants and no provenance. BlindCache shows demand for crypto-backed MCP memory but has no traction.
- **White space for Credenza:** person-owned memory and credentials, with (1) per-agent cryptographic grants that can be revoked and time-boxed, (2) signed provenance on each record (which agent wrote what, when, under which grant), (3) bitemporal queries, (4) an open, documented export or replication format, which answers the "import symmetry" complaint, and (5) erasure by crypto-shredding.
- **Feature ideas from competitors:**
  - Ship the MCP tool surface Mem0 popularised (`add`/`search`/`list`/`delete`), so Credenza drops in for OpenMemory.
  - Add a dashboard that shows which agents are connected and what each was granted.
  - Offer a "memory import" path from ChatGPT, Claude and Gemini exports, as Claude and Gemini did.
  - Expose point-in-time and "as known at" queries in Graphiti's vocabulary.
  - Publish an open archive format and aim for two implementations, which the portability critic says no one has.
  - Report a LoCoMo or LongMemEval score, since buyers compare memory products on these.
- TEE-based "private AI" (NEAR, Phala, Apple PCC-style) protects *computation*. It does not give the user an owned, portable store. Credenza can complement it, for example by granting a TEE agent time-boxed access, rather than compete with it.

### Gaps
- LangMem (LangChain): not researched in this pass. From training knowledge it is an SDK for memory on top of LangGraph stores, with no ownership or crypto features, but this is **unverified**.
- Apple Private Cloud Compute, Brave Leo and Venice architecture details: not fetched. No primary-source claims.
- Supermemory product details (connectors, MCP), and whether any vendor offers per-record encryption or signed provenance: not found.
- Current GitHub star counts for Graphiti, Letta, Cognee and Supermemory: not retrieved. Mem0's 41k is third-party and vendor-reported.
- Whether OpenAI shipped a structured memory export in 2026: sources conflict.

## Q2. Market signals: funding, size estimates, adoption

### Takeaway
Agent memory is a small but funded category, with roughly $50M disclosed across the leading startups. Agent identity is drawing larger rounds in 2026 (NewCore $66M, Baselayer $35M). Gartner expects heavy agent penetration of enterprise apps alongside a high project failure rate. Decentralized identity market sizes are inconsistent third-party estimates, roughly $5–7B for 2026.

### Cited Findings
**Agent memory funding**
- Mem0: $24M in total, made up of about $3.9M seed (Kindred Ventures) and about $20M Series A (Basis Set Ventures), with Peak XV, GitHub Fund and YC participating. Announced Oct 28, 2025. No 2026 round found. — [IT Digest](https://itdigest.com/artificial-intelligence/mem0-secures-24m-to-develop-ai-memory-layer/); [CloudsPress](https://www.cloudspress.com/mem0-raises-24-million-to-build-a-cross-model-memory-layer-for-ai-apps/); [ValueAdd VC](https://valueaddvc.com/blog/the-ai-memory-problem-how-startups-are-solving-for-persistent-context)
- Supermemory raised a pre-seed/seed in Oct 2025. Its own blog says $3M (Susa Ventures, Browder Capital, SF1.vc), TechCrunch-cited reports say $2.6M, and one aggregator's "$29M" claim looks unreliable. — [Supermemory blog](https://supermemory.ai/blog/supermemory-raises-3-million-and-building-the-best-memory-engine-for-llms/); [X post](https://x.com/supermemory/status/1975246785905095095); [AIbase](https://news.aibase.com/news/21739); contradicted by [oreateai](https://discover.oreateai.com/discover/supermemory-secures-29-million-to-build-the-persistent-memory-layer-for-ai-agents)
- Letta: $10M seed led by Felicis, Sept 2024, at a reported ~$70M valuation **[older]**. — [Mnemoverse Q3 2026 comparison](https://mnemoverse.com/docs/library/ai-memory-solutions-2026-q3)
- Cognee: €7.5M seed, Feb 2026, EU-based. An earlier $1.5M seed was in Nov 2024. — [Mnemoverse landscape](https://mnemoverse.com/docs/research/ai-memory-landscape-2026); [Mnemoverse Q3 2026](https://mnemoverse.com/docs/library/ai-memory-solutions-2026-q3)
- Memories.ai: $8M (cited in a landscape piece). — [Mnemoverse market landscape](https://mnemoverse.com/docs/research/market-landscape)

**Agent identity funding (2026)**
- NewCore came out of stealth on Jun 15, 2026 with $66M at a $300M valuation (Cyberstarts, Index, Evolution Equity). It governs human and AI-agent identities together: per-agent permissions, lifecycle and revocation. Okta, AWS, Veza, Silverfort and Token Security have launched or expanded agent-identity products. — [TechCrunch](https://techcrunch.com/2026/06/15/ai-agents-are-becoming-employees-newcore-emerges-with-66m-to-give-them-identities/); [TNW](https://thenextweb.com/news/newcore-66-million-ai-agent-identity-security)
- Baselayer: $35M Series A (M13), Sept 28, 2026, bringing its total to about $40M. Its "Know Your Agent" product uses cryptographic credentials to verify agents before financial transactions, with partnerships with Visa, Mastercard, the FIDO Alliance and Google. — [Crypto Briefing](https://cryptobriefing.com/baselayer-35m-series-a-ai-agent-identity/)
- Zaperon: about $729K seed (Oct 2026) for human and non-human identity, with figures that vary by source. — [Dealroom](https://dealroom.co/news/158213-zaperon-raises-729k-seed-to-secure-identities-in-the-agentic-ai-era/)

**Analyst estimates**
- Gartner (Aug 2025): 40% of enterprise apps will have task-specific AI agents by the end of 2026, up from under 5% in 2025. By 2028, agent ecosystems will collaborate across apps, and a third of user experiences will shift to agentic front ends. — [Gartner PR 2025-08-26](https://www.gartner.com/en/newsroom/press-releases/2025-08-26-gartner-predicts-40-percent-of-enterprise-apps-will-feature-task-specific-ai-agents-by-2026-up-from-less-than-5-percent-in-2025)
- Gartner (Jun 2025): by 2028, 33% of enterprise software will include agentic AI (up from under 1% in 2024) and 15% of day-to-day work decisions will be made autonomously. Over 40% of agentic AI projects will be cancelled by the end of 2027 because of cost, unclear value or "inadequate risk controls". — [Gartner PR 2025-06-25](https://www.gartner.com/en/newsroom/press-releases/2025-06-25-gartner-predicts-over-40-percent-of-agentic-ai-projects-will-be-canceled-by-end-of-2027?id=106)
- Gartner (Apr 2026): by 2028, more than half of enterprises will stop paying for assistive AI in favour of outcome-committed platforms. — [Gartner PR 2026-04-02](https://www.gartner.com/en/newsroom/press-releases/2026-04-02-gartner-expects-most-enterprises-to-abandon-assistive-ai-for-outcome-focused-workflow-by-2028)
- Gartner (Sept 2024): at least 500M smartphone users will regularly make verifiable claims with a digital identity wallet by 2026 **[older forecast; realisation not verified]**. — [Gartner PR 2024-09-24](https://www.gartner.com/en/newsroom/press-releases/2024-09-24-gartner-predicts-at-least-500-million-smartphone-users-will-be-using-a-digital-identity-wallet-by-2026)
- Decentralized identity market size for 2026, from third parties that disagree widely: Mordor $7.4B (to $58.7B by 2031), Grand View $6.8B (to $258.2B by 2033), GMI $5B (to $623.8B by 2035), 360iResearch $7.27B (to $35.4B by 2032). A separate report gives only $924M for 2025. — [Mordor](https://www.mordorintelligence.com/industry-reports/decentralized-identity-market); [Grand View](https://www.grandviewresearch.com/industry-analysis/decentralized-identity-market-report); [GMI](https://www.gminsights.com/industry-analysis/decentralized-identity-market/amp); [360iResearch](https://www.marketresearch.com/360iResearch-v4164/Decentralized-Identity-Type-Biometric-Authentication-43419931); [MarketResearch/GMI](https://www.marketresearch.com/One-Off-Global-Market-Insights-v4130/Decentralized-Identity-Opportunity-Growth-Drivers-43536409)
- Gartner has a December 2026 "Market Overview for Decentralized Identity" (paywalled, no figures seen). — [Gartner doc 8710825](https://www.gartner.com/en/documents/8710825)

### Inferences
- Money is moving from "memory as a developer SDK" (2024–25 seeds) to "agent identity and governance" (2026 rounds of $35–66M). Credenza sits between the two: memory plus identity plus grants. Pitching it as "agent governance for personal data" matches where 2026 capital is going.
- Gartner's "inadequate risk controls" reason for cancellations, and NewCore's "permissions, lifecycle, revocation" pitch, both support grant-based, revocable, auditable agent access as a selling point.
- Baselayer's "Know Your Agent with cryptographic credentials" overlaps Credenza's VC-as-records and agent-mailbox model on the agent-verification side. It is a possible partner or competitor in agentic commerce.

### Gaps
- Funding for Zep and Graphiti: not found in this pass.
- No Forrester figures found. No Gartner figure links decentralized identity to AI agents.
- No reliable market size for "agent memory" as a category.
- No figures found for how many enterprises demand memory export in procurement (only one blogger recommends it).

## Q3. Regulatory drivers and the deadlines that create demand in 2026–2028

### Takeaway
The near-term deadlines cluster in **Dec 2026 to Dec 2027**:
- EUDI Wallet availability, about Dec 2026, slipping into early 2027 in some states
- Data Act connected-product design (Sept 2026) and the end of cloud switching charges (Jan 2027)
- CNSA 2.0 new-acquisition gate (Jan 2027)
- AI Act high-risk logging, deferred to Dec 2027 by the Omnibus, if adopted
- Mandatory private-sector EUDI acceptance (Dec 2027)

PQC deadlines (2030 deprecate, 2035 disallow) shape procurement now.

### Cited Findings
**EUDI Wallet and eIDAS 2.0**
- Member states must provide at least one EUDI Wallet within 24 months of the implementing acts entering into force. The acts were published Dec 4, 2024 and in force 20 days later, which puts the date at about **24 Dec 2026**. — [Garrigues](https://www.garrigues.com/en_GB/garrigues-digital/european-digital-identity-wallet-now-has-timetable-tasks-be-completed-december); [MojoAuth](https://mojoauth.com/blog/eudi-wallet-december-2026-relying-parties)
- Baker McKenzie gives **6 Dec 2026** and notes that Germany's official site points to early 2027. The Commission itself doubts every state will be ready. — [Baker McKenzie, Mar 2026](https://www.bakermckenzie.com/en/insight/publications/2026/03/european-union-eudi-wallet-harmonizes-identification-and-age-gating)
- Private services that require strong user authentication must accept the wallet on user request by about **24 Dec 2027**. — [Garrigues](https://www.garrigues.com/en_GB/garrigues-digital/european-digital-identity-wallet-now-has-timetable-tasks-be-completed-december); [Trinsic](https://www.trinsic.id/blog/europe-s-digital-identity-deadline-is-real.-but-the-rollout-won-t-be-uniform)
- Fewer than a third of member states meet the readiness benchmark (Politecnico di Milano observatory). Namirial rates only 3 countries as near-certain. Implementing Regulation (EU) 2026/798 (enrolment) was published Apr 2026, and 31 implementing acts are published in total. — [Namirial](https://www.namirial.com/en/blog/stories/status-check-eudi-wallet/); [Corbado](https://www.corbado.com/blog/eudi-wallet-2026-deadline-rollout-eic-2026)

**EU Data Act**
- Applicable since **12 Sept 2025**. Users get access to data from connected products and can share it with third parties. Products placed on the market after **12 Sept 2026** must be designed for this access. Cloud switching charges must be cost-only until **12 Jan 2027** and are then banned. Legacy long-term contracts must be amended by **12 Sept 2027**. — [EC Data Act](https://digital-strategy.ec.europa.eu/en/policies/data-act); [Data Act explained](https://digital-strategy.ec.europa.eu/en/factpages/data-act-explained); [Latham](https://www.lw.com/en/insights/eu-data-act-what-businesses-need-to-know); [Goodwin](https://www.goodwinlaw.com/en/insights/publications/2025/10/alerts-technology-dpc-navigating-the-eu-data-act-key-obligations)

**EU AI Act (logging and audit)**
- Under the Digital Omnibus provisional agreement, Annex III stand-alone high-risk obligations move to **2 Dec 2027** and Annex I embedded-product obligations to **2 Aug 2028**. Article 12 (automatic record-keeping) and Article 19 (log retention) moved with that deferral and were not softened: "the deadline moved, the record-keeping obligation did not". Records reconstructed after the fact do not satisfy Article 12. — [IAPP](https://iapp.org/news/a/the-eu-ai-act-deadline-moved-the-record-keeping-obligation-did-not); [CMS](https://cms.law/en/gbr/publication/The-EU-s-Digital-Omnibus-on-AI-What-the-Provisional-Agreement-Really-Changes)
- Article 50 transparency obligations applied from **2 Aug 2026**. — [IAPP](https://iapp.org/news/a/the-eu-ai-act-deadline-moved-the-record-keeping-obligation-did-not)
- Adoption is uncertain. DLA Piper (Jun 30, 2026) warned that if the Omnibus was not formally adopted before 2 Aug 2026, the original dates would apply. I did not confirm publication in the Official Journal **[unverified]**. — [DLA Piper](https://knowledge.dlapiper.com/dlapiperknowledge/globalemploymentlatestdevelopments/2026/The-Digital-AI-Omnibus-Proposed-deferral-of-high-risk-AI-obligations-under-the-AI-Act); [EP Legislative Train](https://www.europarl.europa.eu/legislative-train/package-digital-package/file-digital-omnibus-on-ai)

**Post-quantum mandates**
- EU Coordinated Implementation Roadmap (Jun 2025): national PQC roadmaps and pilots by the **end of 2026**, high-risk use cases migrated **no later than the end of 2030**, medium-risk by **2035**. — [EC PQC policy](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography); [EC news](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography); [Keyfactor](https://www.keyfactor.com/blog/the-clock-is-ticking-key-takeaways-from-the-eus-new-post-quantum-cryptography-roadmap/)
- NIST IR 8547 deprecates quantum-vulnerable public-key algorithms (RSA, ECC) after **2030** and disallows them after **2035**. Reports say the final version was published Oct 27, 2026 with the draft's dates kept. One mid-2026 source still called it a draft, and I did not read the final text **[partially unverified]**. — [postquantum.com](https://postquantum.com/security-pqc/nist-ir-8547-final/); [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/); contrast [Encryption Consulting](https://www.encryptionconsulting.com/nist-ir-8547-2030-2035-action-plan/)
- CNSA 2.0 (NSA): CNSA 2.0 algorithms are required in all **new NSS acquisitions from 1 Jan 2027**. Non-compliant equipment is to be phased out by **31 Dec 2030**. Software and firmware signing and networking move to exclusive use by 2030, and browsers, servers and cloud services by **2033**. All NSS are to be quantum-resistant by **2035** (NSM-10). — [SC World](https://www.scworld.com/tech-explainer/cnsa-2-0-and-the-dated-migration-milestones); [Encryption Consulting](https://www.encryptionconsulting.com/nsa-pqc-advisory-cnsa-2-0-2027-deadline/); [postquantum.com CNSA guide](https://postquantum.com/cnsa-2-0/complete-guide/)

### Inferences
- **2026–2028 demand calendar for Credenza:**
  - Dec 2026 to early 2027: EUDI wallets go live, so there are real PID and (Q)EAA credentials for a personal store to hold, query bitemporally and grant to agents.
  - Jan 2027: CNSA 2.0 acquisition gate and the end of Data Act switching fees.
  - Dec 2027: mandatory private-sector EUDI acceptance, and AI Act Article 12 automatic logging for high-risk systems.
  - 2030: EU high-risk PQC migration and NIST deprecation.
- An append-only, signed, bitemporal log of agent actions and grants is a ready-made form of Article 12 "automatic recording". IAPP's point that reconstructed logs don't count favours systems that record at write time.
- PQC-by-default storage of long-lived personal data (credentials, health, finance) is a "harvest-now-decrypt-later" story that matches the EU 2030 and NIST 2030/2035 dates. Few or no memory products advertise PQC; none was found in this research.
- Data Act and GDPR portability make a structured, re-importable export of agent memory a compliance requirement and not only a feature, as the DEV critic also argues.

### Gaps
- GDPR Art. 20 portability and DMA Art. 6(9) (continuous real-time portability for gatekeepers): not separately sourced in this pass. Both are long-standing (GDPR 2018; DMA obligations from Mar 2024 **[older, from background knowledge, unverified here]**). No 2026 enforcement action on AI memory portability was found.
- No regulator guidance found that applies the right to erasure specifically to LLM or agent memory, or that endorses crypto-shredding as erasure.
- Final adoption and Official Journal publication of the AI Act Digital Omnibus: not confirmed.

## Q4. Developer sentiment: what developers want from agent memory

### Takeaway
Developers and buyers complain about lock-in (memory is "the main switching cost"), loss of structure and provenance on export, and the lack of a neutral standard. Verifying and removing false memories is named as an unsolved problem. These map directly onto Credenza's signed records, bitemporality, grants and crypto-shredding.

### Cited Findings
- "Memory, not the model, is now the main switching cost." Lock-in has three layers: behavioural (preferences), context (project state and decisions) and relationship (who established what, and when). — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)
- The author's wishlist:
  - exports that keep structure, attribution, relationships, **temporal validity**, **permission scopes** and **provenance**
  - an open archive format that standard tools can verify
  - a **read/write protocol so multiple tools share one memory store, using standard authorization**
  - neutral governance like the OCI
  - export written into procurement requirements — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)
- The author links GDPR portability and erasure rights, and the AI Act's 2 Aug 2026 date, to structured export becoming a compliance matter. — [DEV portability test](https://dev.to/stantyan/i-tested-7-ai-memory-products-for-portability-all-7-lock-you-in-31pm)
- "Verification of stored false memories" and "removing false memories" are listed as open problems for the field. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)
- Context gaps hurt productivity: Qodo (2025, n=609) found 65% of developers say AI misses relevant context. METR (2025, n=16) found experienced developers took 19% longer on familiar repos. — cited in [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026) (secondary)
- Benchmarks buyers use: LoCoMo (50 conversations, 7,512 questions; vendors usually run about 1,986), LongMemEval (ICLR 2025) and BEAM (up to 10M tokens). Vendor scores are self-reported subsets. — [Mnemoverse](https://mnemoverse.com/docs/research/ai-memory-landscape-2026)
- The Mem0 MCP review frames it as "AI memory that actually scales (if you pay)", which signals friction over moving from local to hosted. — [ChatForest](https://chatforest.com/reviews/mem0-mcp-server/)

### Inferences
- The developer wishlist (multi-tool read/write protocol, standard authorization, provenance, temporal validity, permission scopes, verifiable archive) is close to a description of Credenza: a TSP/DWN-style protocol, grants, signed records, bitemporal store and open export. Positioning line: "the interoperable memory store the portability critics are asking for."
- "False memory verification" is answered by provenance: every record is signed by its writer (agent or issuer) under a grant, so a wrong memory can be traced, invalidated in valid time without losing transaction history, and audited.
- Opportunity: publish Credenza results on LoCoMo or LongMemEval through its MCP server, even if not state of the art, so it can sit in the comparison tables buyers already read.

### Gaps
- No large-sample survey (Stack Overflow, JetBrains, etc.) specifically on agent memory privacy or portability was found.
- Hacker News and Reddit sentiment was not sampled in this pass.
- No data found on how much developers would pay for user-owned memory, or on how often memory is shared between agents in practice.
