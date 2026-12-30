---
type: Decision
status: accepted
date: 2026-12-30
openspec: [agent-access]
---
# M3 MCP decisions

Decisions of the `m3-mcp` change, settled on 2026-12-30 with the recommended defaults before the thirteen `agent-access` requirements moved from `product-spec`, and open to amendment while the change is open.

## The owner keystore signer is a CLI helper

D2: `credenza-signer` holds the owner's keys in the OS keystore, bootstraps its own local TSP relationship with the MCP process and shows each confirmation; a menu-bar app can replace it later.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}

<option id="cli-signer" outcome="chosen">

A CLI helper: cheapest to build and test, and it works over SSH and in CI.

</option>

<option id="menubar-signer" outcome="rejected">

A menu-bar app first: a UI to build and sign on three platforms before the first agent works.

</option>

## The agent tool list is fixed

D3: the ten tools are listed whatever the grant covers, and `named_query` answers `UnknownQuery` or `NoAuthority` itself.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}

<option id="fixed-list" outcome="chosen">

A fixed list: it stays testable and `tools/list` needs no grant lookup.

</option>

<option id="list-by-grant" outcome="rejected">

List by grant: the list would leak the shape of the grant to the model.

</option>

## Agent VIDs are did:peer:2 only

D4: adr:0011 stands; adr:0014 and the requirement "The MCP server is an agent VID" drop the `did:webvh` sub-identity option.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}
- motivated_by:: [[decisions#TSP only]]

<option id="peer-only" outcome="chosen">

`did:peer:2`, created in the TSP handshake: no public, resolvable agent identity.

</option>

<option id="webvh-sub" outcome="rejected">

A `did:webvh` sub-identity: nothing needs a public agent identity in v1.

</option>
