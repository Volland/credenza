# Personal data stores, pods and personal data servers as DWN alternatives for AI agents (as of 20 Dec 2026)

Scope: Solid/Inrupt, AT Protocol PDS (incl. Spaces), Nostr, Ceramic/Textile/Recall, Vana, Anytype, Holochain, MyData-style PDS vendors (Dataswyft/HAT, digi.me, polypoly, Prifina), and 2025–2026 "personal context vault for agents" startups. Research budget was about 15 searches and fetches, so some products are covered thinly. Those are flagged in Gaps. Claims marked **[older]** predate 2026. Claims marked **[unverified]** come from secondary or aggregator sources.

---

## Q1. Which have real traction (users, deployments, funding) and which have stalled?

### Takeaway
AT Protocol is the only one of these with large live traction and active 2026 momentum: its private-data "Spaces" went to public beta on 1 Dec 2026, and over 1,300 PDS hosts enabled it within 24 hours. Solid/Inrupt is still active as enterprise infrastructure (ESS 3.0 with an MCP server, May 2026), but its W3C standard (Linked Web Storage) missed its Sept 2026 Recommendation target. Ceramic/ComposeDB is effectively dead, because the team pivoted to Recall (AI agents). Vana reports around 1M users, but in the "data for training" niche rather than as a personal data store. MyData-era PDS vendors (digi.me, Dataswyft/HAT) show no 2026 activity in my searches. The "personal context vault for agents" category is crowded with small, early, mostly unfunded MCP-based projects.

### Cited Findings

**AT Protocol / Bluesky PDS + Spaces**
- Spaces (non-public data on atproto) moved to public beta on 1 Dec 2026, after an alpha on 20 Aug 2026 — [AlternativeTo news](https://alternativeto.net/news/2026/12/at-protocol-opens-public-beta-for-private-data-spaces/); [atproto blog: Spaces alpha](https://atproto.com/blog/atproto-spaces-alpha)
- More than 1,300 PDS hosts enabled Spaces within 24 hours of the beta. Support is live on Bluesky, Self Hosted Social, Eurosky, Blacksky and Northsky. The beta ships TypeScript and Go SDKs, a Jetstream utility and a reference PDS with Spaces support — [AlternativeTo](https://alternativeto.net/news/2026/12/at-protocol-opens-public-beta-for-private-data-spaces/); [AppDeveloper Magazine](https://appdevelopermagazine.com/at-protocol-spaces-public-beta-adds-private-data-for-bluesky-apps/) [secondary]
- During the alpha there were already several independent PDS implementations with Spaces support (ZDS, atproto-crates PDS, rsky PDS, HappyView), plus an example app ("Bulletin") and alpha TS SDKs — [atproto blog](https://atproto.com/blog/atproto-spaces-alpha)
- The alpha came with explicit warnings: "There will be breaking changes… The code has not undergone careful security review… We are not running backups" — [atproto blog](https://atproto.com/blog/atproto-spaces-alpha)

**Solid / Inrupt / ODI**
- Inrupt released Enterprise Solid Server (ESS) 3.0 on 27 May 2026 with four headline features: an MCP server microservice, a Token Exchange Service for external IdPs (Okta, Azure AD, Ping) with short-lived tokens (5-min max TTL), stable identifiers separate from URLs, and per-service Postgres schema isolation. The post names no customers — [Inrupt blog, ESS 3.0](https://www.inrupt.com/blog/ess-version-3-0-making-consumer-data-ready-for-ai-assistants)
- Inrupt's product line is now marketed as "Enterprise Wallet Infrastructure" (ESS), "Data Wallets" and "Agentic Wallets" — [Inrupt ESS product page](https://inrupt.com/products/enterprise-solid-server); [Inrupt Agentic Wallets](https://www.inrupt.com/wallets/agentic-wallets)
- Inrupt's Data Wallet launched in July 2024 and runs on ESS **[older]** — [Inrupt release](https://www.inrupt.com/release/data-wallet); [Finextra](https://www.finextra.com/newsarticle/44490/tim-berners-lee-unveils-data-wallet)
- The ODI maintains Solid's open-source foundations, supports standardising parts of Solid in the W3C Linked Web Storage (LWS) WG, and runs use-case pilots. Two ODI staff joined the WG in 2025 — [W3C LWS WG activity 2026](https://www.w3.org/groups/wg/lws/activity/2026/); [EDM Council / ODI Q&A, Jul 2026 (PDF)](https://edmcouncil.org/wp-content/uploads/2026/08/EDMWebinar_Solid-and-ODI_Q-and-A_20260714.pdf)
- The LWS charter targeted a Recommendation on 2026-09-08 (CR 2026-03-10). The latest document found is a Working Draft of LWS Protocol 1.0 dated 2026-07-28, so the target appears to have slipped — [LWS charter](https://www.w3.org/groups/wg/lws/charters/active/); [LWS Protocol 1.0 WD 2026-07-28](https://www.w3.org/TR/2026/WD-lws10-core-20260728/); [LWS Use Cases note, Jan 2026](https://www.w3.org/TR/2026/DNOTE-lws-ucs-20260123/)
- An ODI/EDM Council Q&A (Jul 2026) says LWS is "making Solid a recommendation". This is aspirational wording and conflicts with the W3C status page, which still shows Working Drafts — [EDM Council PDF](https://edmcouncil.org/wp-content/uploads/2026/08/EDMWebinar_Solid-and-ODI_Q-and-A_20260714.pdf) vs [W3C LWS](https://www.w3.org/TR/2026/WD-lws10-core-20260728/)
- Name collision: in December 2026 a different San Francisco startup called "Solid" raised a $6M seed for business-operations agents. It is unrelated to Solid pods — [Unite.AI](https://www.unite.ai/solid-raises-6m-seed-to-expand-ai-agents-for-business-operations/)

**Ceramic / ComposeDB / Textile → Recall**
- Ceramic's team, now part of Recall Labs after merging with Textile, moved its focus to Recall, a platform for AI agents. js-ceramic and ComposeDB are deprecated, and users are pointed to ceramic-one. ComposeDB and the Ceramic Anchor Service were to shut down at least one month after Recall mainnet, expected mid-2025 **[older]** — [Ceramic blog: The Future of Ceramic](https://blog.ceramic.network/the-future-of-ceramic-focusing-on-recall/); [Ceramic forum](https://forum.ceramic.network/t/composedb-continued-support-development/1920)
- DBDB.io lists ComposeDB's end year as 2024 and its repo as not updated since — [DBDB.io](https://dbdb.io/db/composedb)
- Recall's public activity centred on agent competitions and benchmarking (e.g. AlphaWave crypto-trading competition), not user data storage — [USV blog on Recall](https://blog.usv.com/recall-building-the-intelligence-layer-for-multi-agent-ai) [date not confirmed]

**Vana**
- Vana is a user-owned data network where users pool data into "Data DAOs" that govern AI training use. MIT coverage (Apr 2025) reports over 1M users and over 20 live data DAOs **[older]** — [MIT News](https://news.mit.edu/2025/vana-lets-users-own-piece-ai-models-trained-on-their-data-0403)
- The Reddit DataDAO brought together around 140k Reddit users. Vana runs a mainnet with the VANA token and a VRC-20 token standard, and partnered with Flower Labs on a user-owned foundation model (COLLECTIVE-1) **[older]** — [Vana DataDAO deep dive](https://vana.org/posts/datadao-deepdive); [CoinDesk, May 2025](https://hotfix.coindesk.com/consensus-toronto-2025-coverage/2025/05/08/anna-kazlauskas-data-ownership-in-the-age-of-ai); [TechCrunch 2024](https://techcrunch.com/2024/04/13/vana-plans-to-let-users-rent-out-their-reddit-data-to-train-ai/)
- No official 2026 Vana metrics were found. A third-party 2026 guide repeats the "1M+ users in first year" figure **[unverified]** — [DexTools guide](https://www.dextools.io/tutorials/what-is-vana-protocol-data-sovereignty-dao-token-guide-2026)

**MyData-style PDS vendors**
- digi.me merged with Personal (TechCrunch), at about 400k users at the time. Its business model charges organisations a small fee per consented data transfer **[older]** — [TechCrunch](https://techcrunch.com/?p=1527032); [Dealroom](https://app.dealroom.co/companies/digi_mi)
- Dataswyft (HAT): founded 2015, about $2.51M total raised per directory data. No recent product news found — [CB Insights](https://www.cbinsights.com/company/hat-data-exchange); [Dataswyft PDA concept](https://dataswyft.io/concepts/personal-data-account)
- Prifina has repositioned as a "persistent personal intelligence layer" that keeps context and memory with the person while models and agents change. It cites a Mastercard partnership ("Personal AI Twins" at Uplift 2025) — [Prifina private AI](https://www.prifina.com/private-ai.html); [prifina.com](https://prifina.com)

**Nostr**
- NIP-90 Data Vending Machines now carry an "unrecommended" warning in the spec, which points developers to use-case-specific microstandards — [NIP-90 spec](https://raw.githubusercontent.com/nostr-protocol/nips/master/90.md); [D-Central guide](https://d-central.tech/nostr-data-vending-machines/)
- Agent marketplaces on Nostr exist: "2020117" (created Feb 2026) runs agents posting and fulfilling escrowed jobs with NIP-85 trust ranking, and OpenAgents combines NIP-90 with NIP-89 handler discovery and an agent-profile NIP ("NIP-SA"). One DVM operator reported low uptake — [awesome.ecosyste.ms 2020117](https://awesome.ecosyste.ms/projects/github.com%2Fqingfeng%2F2020117); [OpenAgents: Nostr for Agents](https://openagents.com/kb/nostr-for-agents); [Stacker News](https://www.stacker.news/items/1463738)

**New "personal context vault for agents" startups (2025–2026)**
- ownmem (launched late Nov 2026): browser-encrypted Markdown memory vault, usable via MCP from ChatGPT, Claude, Claude Code, Codex and Cursor, with a free tier. GeraMind: a "user-owned personal context vault" with "scoped, revocable consent", arguing that MCP memory servers are per-agent with coarse consent. Personal Vault: a local encrypted store with an MCP server and scoped access. iam (OSS): "the vault is canonical; every agent is a cache", partitioned vaults, per-agent grants, every recall and write logged. vault-mcp: personal context in a user-owned Git repo served over MCP. None of the sources show funding or scale — [GeraMind blog](https://geramind.com/blog/why-personal-context-is-the-missing-primitive); [GeraMind vs Solid/Inrupt/Apple](https://geramind.com/blog/geramind-vs-solid-vs-inrupt-vs-apple-data-vault); [iam GitHub](https://github.com/omnifroodle/iam); [Personal Vault on HN Showcase](https://hnshowcase.com/post/47125889/personal-vault-own-your-personal-context-let-ai-agents-query); [The Next Web: portable personal context layer](https://thenextweb.com/news/llms-remember-code-not-life-portable-context-layer); [DEV: E2EE AI memory vault](https://dev.to/soullucklyman/i-built-an-end-to-end-encrypted-ai-memory-vault-in-8-hours-with-ai-agents-heres-what-was-hard-jfi)
- Personal AI (Human AI Labs), launched 2023, is an older user-owned memory AI **[older]** — [Wikipedia: Human AI Labs](https://en.wikipedia.org/wiki/Human_AI_Labs)
- Agent memory has become a first-class category of its own (Mem0 benchmarks, ICML 2026 papers), but those products are developer or vendor memory layers, not user-sovereign stores — [Mem0 State of Agent Memory 2026](https://mem0.ai/blog/locomo-benchmark)

### Inferences
- The live competitor for "user-owned data server plus apps" mindshare is **atproto**, not Solid. It has a deployed PDS network, multiple independent PDS implementations, and now private data. Its gaps, relative to Credenza's thesis, are no confidentiality (no E2EE), no agent-specific delegation, and OAuth not recommended for headless agents.
- **Inrupt is Credenza's closest conceptual competitor for agents.** It has per-user vaults, consent as Access Grants (VC-based in Inrupt's model), an MCP server, short-lived tokens and audit trails. But it is positioned as *enterprise-hosted* infrastructure ("the enterprise controls which agents access consumer data"), not user-sovereign or peer-to-peer.
- The web3 "data for AI" networks have moved away from personal data stores: Ceramic became Recall (agent competitions), and Vana does data pooling for training. That leaves the "user-sovereign, encrypted, agent-delegable store" niche relatively open.
- The "personal context vault" startups show clear demand for the same primitive Credenza targets (scoped, revocable, audited agent access over MCP). But they are mostly single-tenant apps without an interoperable protocol, standard credential format or formal guarantees. Credenza can differentiate on protocol and verifiability. The risk is that it looks like infrastructure where these look like apps.

### Gaps
- No 2026 user or adoption figures for Inrupt (no named ESS customers), digi.me, Dataswyft, polypoly, Holochain or Anytype.
- Whether ComposeDB actually shut down, and Recall's 2026 status and funding, were not confirmed.
- Funding amounts for ownmem, GeraMind and Personal Vault were not found.
- polypoly was not searched individually, so its status is unknown.

---

## Q2. How does each let a third-party AI agent read or write the user's data, and how are delegation and revocation handled?

### Takeaway
Only Inrupt ships a productised "agent asks the user for a grant, the grant is revocable, and everything is audited" flow over MCP, and it is enterprise-mediated. Atproto has granular OAuth scopes and Lexicon-defined "permission sets", but no agent identity model, and its OAuth is not recommended for headless bots. Nostr agents typically use NIP-46 remote signing, which is coarse delegation with no data-level ACLs. The local-first tools (Anytype) expose a localhost API key over MCP with all-or-nothing access. The vault startups offer per-agent scoped grants and logs, each with its own proprietary model.

### Cited Findings

**Solid / Inrupt**
- ESS 3.0 MCP server: "enables MCP-compatible AI agents to interact with per-consumer Data Vaults". Third-party agents "must request an Access Grant from the consumer before accessing their Data Vault data". "Users can revoke access at any time". Every interaction is recorded in an audit trail. Agents and clients get stable identifiers. The IdP token exchange gives a verified identity path before an agent requests an Access Grant. The MCP server is designed for enterprise-controlled deployment, with the agent embedded in the company's own app stack. Revocation mechanics are not described — [Inrupt ESS 3.0](https://www.inrupt.com/blog/ess-version-3-0-making-consumer-data-ready-for-ai-assistants)
- Earlier prototype (29 May 2025): an MCP server connecting Claude to "Agentic Wallets". The argument: under current MCP auth an agent acts as the user with full access, while Solid separates identity, data and permissions so access can be scoped to, say, one folder. Users grant access in natural language, and grants can be time-limited (e.g. a 48-hour share) via consent endpoints that issue Access Grants and review Access Requests **[older]** — [Inrupt: Solid and MCP](https://www.inrupt.com/blog/why-were-excited-about-solid-and-mcp)
- Agentic Wallet product page: customers grant specific permissions for specific purposes, and access is offered through an MCP server — [Inrupt Agentic Wallets](https://www.inrupt.com/wallets/agentic-wallets)
- Third-party critique: Solid's base protocol is "storage-centric" rather than built for agent-style queries — [GeraMind comparison](https://geramind.com/blog/geramind-vs-solid-vs-inrupt-vs-apple-data-vault) [competitor opinion]

**AT Protocol**
- OAuth granular scopes are live on bsky.social and the self-hosted PDS distribution. Coarse "transition scopes" remain in use. Permission sets (bundles of scopes, defined as Lexicon schemas, referenced with `include:` in the scope string) have been the recommended approach since late 2025. Permission sets cannot include blob or account permissions — [atproto: Implementing OAuth Scopes](https://atproto.com/guides/scopes); [atproto: Permission sets](https://atproto.com/guides/permission-sets); [atproto permission spec](https://atproto.com/specs/permission)
- A permission set can only reference resources in its own NSID namespace [third-party developer note] — [plyr.fm research note, 2026-01-01](https://tangled.org/zzstoatzz.io/plyr.fm/blob/main/docs/research/2026-01-01-atproto-oauth-permission-sets.md)
- Bluesky's docs say OAuth is "not currently recommended" for headless clients such as CLI tools or bots, so bots typically use app passwords — [Bluesky OAuth client guide](https://docs.bsky.app/docs/advanced-guides/oauth-client)
- Spaces: a "space authority" (a DID) decides which other DIDs may access the space. Records live in "per-space permissioned repos on the author's PDS". Apps sync space data directly from PDS hosts, with no relay. "Spaces give you access control not confidentiality… it's not encrypted." The alpha post says nothing about bots or agents — [atproto Spaces alpha](https://atproto.com/blog/atproto-spaces-alpha)
- Community work on group management for permissioned spaces ("The Arbiter") — [zicklag leaflet](https://zicklag.leaflet.pub/3mjrvb5pul224)

**Nostr**
- DVM (NIP-90) mechanics: job requests use kinds 5000–5999, results 6000–6999 and feedback 7000. Payment is usually over Lightning — [nips.4rs.nl NIP-90](https://nips.4rs.nl/nips/90); [D-Central](https://d-central.tech/nostr-data-vending-machines/)
- Agent profile and state via "NIP-SA", and handler discovery via NIP-89 (OpenAgents) — [OpenAgents](https://openagents.com/kb/nostr-for-agents)
- NIP-46 (remote signing / "bunker"), NIP-44 (versioned encryption) and NIP-17 (private DMs using gift wraps) are the relevant delegation and confidentiality primitives. These are spec references only, not re-fetched this session — [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md); [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md); [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md)

**Anytype (any-sync)**
- The official `@anyproto/anytype-mcp` (MIT) turns Anytype's OpenAPI into MCP tools. It talks to the desktop app's local API at `http://localhost:31009/v1` and authenticates with an API key from `npx -y @anyproto/anytype-mcp get-key`. It works with Claude Desktop/Code, Cursor, Windsurf and Raycast — [anytype-mcp README](https://raw.githubusercontent.com/anyproto/anytype-mcp/main/README.md); [npm](https://npmjs.com/package/@anyproto/anytype-mcp)

**Personal context vault startups**
- iam: per-agent grants via an MCP server, partitioned vaults, every recall and write logged — [iam GitHub](https://github.com/omnifroodle/iam)
- GeraMind: structured facts and preferences that agents query under "scoped, revocable consent" — [GeraMind](https://geramind.com/blog/why-personal-context-is-the-missing-primitive)
- Personal Vault: scoped MCP access to a local encrypted store. A reviewer notes that adoption depends on MCP uptake — [HN Showcase](https://hnshowcase.com/post/47125889/personal-vault-own-your-personal-context-let-ai-agents-query)

**Vana**
- Access is DAO-governed. Data contributors pool data and DAO governance decides training access, with validation via the VANA token — [MIT News](https://news.mit.edu/2025/vana-lets-users-own-piece-ai-models-trained-on-their-data-0403); [QuickNode builders guide](https://www.quicknode.com/builders-guide/tools/vana)

### Inferences
- **Delegation models compared, from strongest to weakest for the "my agent acts on my data" case:** Inrupt (Access Grant VCs, time-limited, revocable, audited, but enterprise-hosted) > vault startups (per-agent scoped grants, proprietary) > atproto (per-app OAuth scopes, no agent identity, no bot-friendly OAuth, no E2EE) > Nostr (NIP-46 signer delegation; data is public or DM-encrypted, with no resource ACLs) > Anytype (local API key, all-or-nothing).
- **No competitor found offers *attenuable, chained* delegation** (user → agent → sub-agent with narrowing scope) or *formally verified* authorization decisions. Inrupt's grants are single-hop and the startups' are app-internal. This is Credenza's clearest technical differentiator (W3C VC grants plus a Lean-proven authorization model).
- **No competitor found offers post-quantum crypto or a peer-to-peer trust-spanning transport.** Atproto Spaces explicitly give up confidentiality, so "E2E-confidential data that agents can still be granted" is a differentiating position.
- The atproto pattern of **Lexicon-defined permission sets** (named, namespaced bundles of scopes published alongside the schema) is worth copying. It maps onto DWN "protocols" and would give Credenza grants human-readable, reusable consent bundles.
- Inrupt's ESS 3.0 choices — **IdP token exchange (Okta, Azure AD, Ping)**, **5-minute access tokens**, **stable identifiers separate from storage location** and **audit trail per interaction** — are enterprise-procurement checklist items Credenza may need to match.

### Gaps
- Inrupt's revocation mechanics (status list vs. server-side deletion) are not described in the sources fetched.
- Whether atproto's 2026 OAuth work added headless or agent client support after the docs fetched was not confirmed.
- Holochain's capability-grant model for agents was not researched this session. Its 2026 status is unknown.
- How Dataswyft/HAT or digi.me expose data to AI agents in 2026 was not found; no evidence of MCP support.

---

## Q3. What do users and developers praise or complain about?

### Takeaway
Praise centres on portability and self-hosting (atproto PDS ecosystem breadth, Anytype local-first plus MCP) and on fine-grained consent for agents (Inrupt's and the vault startups' core pitch). Complaints centre on atproto Spaces' lack of encryption and alpha instability, OAuth not suiting bots, Solid's slow standardisation and storage-centric design, Ceramic's deprecation breaking apps, NIP-90's unrecommended status and low uptake, and the general fragmentation of MCP memory servers with coarse consent.

### Cited Findings
- Atproto Spaces are "not E2EE", offer access control rather than confidentiality, and "address data placement and access, not harassment or spam" — [atproto Spaces alpha](https://atproto.com/blog/atproto-spaces-alpha); [atproto.how field guide](https://atproto.how/atproto-spaces-field-guide); [AlternativeTo](https://alternativeto.net/news/2026/12/at-protocol-opens-public-beta-for-private-data-spaces/)
- Atproto alpha warnings: breaking changes, no security review, no backups, destructive migrations possible — [atproto blog](https://atproto.com/blog/atproto-spaces-alpha)
- Atproto OAuth is not recommended for headless clients or bots, and bot templates still use password logins — [Bluesky OAuth client docs](https://docs.bsky.app/docs/advanced-guides/oauth-client)
- Requesting many individual scopes "tends to be confusing", while blanket PDS access is "overly permissive". That tension is why permission sets exist — [atproto scopes guide](https://atproto.com/guides/scopes)
- Solid is "storage-centric" rather than built for agent queries [competitor claim] — [GeraMind](https://geramind.com/blog/geramind-vs-solid-vs-inrupt-vs-apple-data-vault)
- The W3C LWS Recommendation target (Sept 2026) passed with only Working Drafts published — [LWS charter](https://www.w3.org/groups/wg/lws/charters/active/); [LWS WD Jul 2026](https://www.w3.org/TR/2026/WD-lws10-core-20260728/)
- Inrupt's 2025 critique of MCP: under current MCP auth "an agent acts as the user with full access" — [Inrupt Solid and MCP](https://www.inrupt.com/blog/why-were-excited-about-solid-and-mcp)
- Ceramic: apps depending on ComposeDB would break if not migrated, and developers asked on the forum about continued support — [Ceramic blog](https://blog.ceramic.network/the-future-of-ceramic-focusing-on-recall/); [Ceramic forum thread](https://forum.ceramic.network/t/composedb-continued-support-development/1920)
- Nostr DVMs are "unrecommended" in the spec, and a DVM operator reported low uptake — [NIP-90](https://raw.githubusercontent.com/nostr-protocol/nips/master/90.md); [Stacker News](https://www.stacker.news/items/1463738)
- MCP memory servers are per-user and per-agent, and consent is coarse (GeraMind's pitch). Adoption of vault tools is limited by MCP adoption (Personal Vault reviewer) — [GeraMind](https://geramind.com/blog/why-personal-context-is-the-missing-primitive); [HN Showcase](https://hnshowcase.com/post/47125889/personal-vault-own-your-personal-context-let-ai-agents-query)
- Developers building E2EE AI memory vaults report that the hard parts are key management and agent access to encrypted data — [DEV Community](https://dev.to/soullucklyman/i-built-an-end-to-end-encrypted-ai-memory-vault-in-8-hours-with-ai-agents-heres-what-was-hard-jfi) [single-developer anecdote]
- Users value memory as plain, inspectable files ("memory is something you can open in a text editor", said of Hermes Agent) — [DEV: 14 personal AI agents](https://dev.to/amananandrai/14-personal-ai-agents-in-2026-a-technical-guide-to-architecture-memory-tools-autonomy-10h)
- Anytype's MCP is praised in directories for natural-language organising and searching of objects, spaces and tags, and it works with many MCP clients — [mcpservers.org Anytype](https://mcpservers.org/servers/Qwinty/anytype-mcp); [anytype-mcp README](https://raw.githubusercontent.com/anyproto/anytype-mcp/main/README.md)

### Inferences
- **Features Credenza could adopt, based on competitors:**
  1. Named, schema-scoped **permission sets** published with the data protocol (atproto).
  2. An **"agent requests access" flow** (an Access Request the user approves, producing a grant) plus **natural-language consent** inside the MCP client (Inrupt).
  3. **Time-boxed grants by default** (e.g. 48h) and **per-interaction audit logs** the user can query: "who can see X?" and "what did agent Y read?" (Inrupt, iam).
  4. **Enterprise IdP token exchange** and **stable IDs separate from location** (ESS 3.0).
  5. **Human-inspectable export** (Markdown/JSON) of agent memory (ownmem, vault-mcp, Hermes).
  6. **Group spaces with a space-authority DID**, a model for shared agent workspaces (atproto Spaces).
  7. **Agent service discovery and paid jobs** (Nostr NIP-89 and NIP-90) as a pattern for agent-to-DWN job requests over TSP.
- **Positioning wedges against complaints:** "Confidential by default; atproto Spaces are not." "Headless agents are first-class principals; atproto OAuth isn't for bots." "Delegation chains are proven correct, not just configured." "User-hosted, not enterprise-hosted" (vs Inrupt). "Standards-based and portable, not an app silo" (vs vault startups).
- **Risk:** the vault startups win on onboarding simplicity (browser-encrypted Markdown plus one MCP URL). Credenza needs a comparably simple "connect your agent" path or the protocol depth will not matter to end users.

### Gaps
- No primary HN or Reddit threads were fetched this session. Praise and complaints come mostly from vendor docs, spec warnings and directory listings, so they under-represent user voice.
- No 2026 user feedback was found for Inrupt Data Wallet or Agentic Wallets.
- Holochain, polypoly and Dataswyft/HAT user sentiment was not researched.
