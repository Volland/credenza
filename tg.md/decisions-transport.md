---
type: Decision
status: proposed
date: 2026-12-20
---
# Transport decisions

How TSP messages physically travel between parties on each host, browser included; proposed for `m2-tsp-identity` and not yet accepted.

## Browser TSP carrier

In wasm32, `cz-tsp` carries TSP over a host-injected byte carrier: the JavaScript host moves CESR bytes over HTTPS in `tsp_sdk`'s intermediary shape, and the core never opens a connection.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary, note: "no sockets in the wasm32 core"}
- motivated_by:: [[constraints#TSP SDK transports]] {note: "the SDK's transports need tokio net, which does not build for wasm32"}
- motivated_by:: [[decisions#TSP only]] {note: "the carrier is not an API"}
- motivated_by:: [[decisions#Rust engineering baseline]] {note: "core crates do no I/O"}

`cz-tsp` defines `Transport` as a byte carrier (`send(endpoint, bytes)`, `receive(endpoint, cursor) -> stream of (cursor, bytes)`, `ack(endpoint, cursor)`), the same pattern as `Fetch` in DID resolution. Native hosts implement it with the `tsp_sdk` transports; the browser host implements it with `fetch` for send and ack, and `EventSource` or a streaming `fetch` for receive. Sealing, opening, routing and admission stay in Rust and are identical on every host. Browser packages are deferred past v1, so M2 needs only the trait shape and a wasm32 build of `cz-tsp` with a mock carrier.

<option id="host-injected-https" outcome="chosen">

A host-injected carrier speaking the `http(s)` shape of `tsp_sdk` intermediaries: `POST` to send, SSE with a `Last-Event-ID` cursor to receive, cumulative ack. A relay serves native and browser clients on one endpoint, and the core stays free of sockets.

</option>

<option id="sdk-async-in-wasm" outcome="rejected">

Enable `tsp_sdk`'s `async` feature in the wasm32 build. It does not compile: tokio's `net` pulls `mio`, which refuses `wasm32-unknown-unknown`.

</option>

<option id="credenza-websocket-protocol" outcome="rejected">

A Credenza-specific WebSocket framing for browsers. It is a second carrier that `tsp_sdk` intermediaries do not speak, and every relay would have to run both.

</option>

<option id="webtransport" outcome="deferred">

WebTransport (HTTP/3) carrying TSP. No TSP transport binding exists for it in `tsp_sdk`; revisit if one is proposed upstream.

</option>

<consequence kind="good">

The browser and native paths share every byte of TSP and admission logic; only the carrier differs, and it never sees plaintext.

</consequence>

<consequence kind="bad">

The browser package must ship JavaScript glue for the carrier, kept in step with the `tsp_sdk` HTTP intermediary protocol.

</consequence>

<consequence kind="risk">

Browser `EventSource` sends `Last-Event-ID` only on its own reconnects, so the first connect after a reload needs the cursor another way. Settled with the owner on 2026-12-22: the browser carrier uses a streaming `fetch` that always sends `Last-Event-ID` from the persisted cursor, and relays never take the cursor from the URL (`m2-tsp-identity` design D15).

</consequence>

## Relays publish an HTTPS TSP endpoint

Every relay lists an `https` TSP endpoint in its node DID document and answers browser CORS preflight on it, so a browser can reach it without a different transport.

- motivated_by:: [[decisions-transport#Browser TSP carrier]] {weight: primary}
- motivated_by:: [[constraints#TSP SDK transports]]
- motivated_by:: [[decisions#TSP only]] {note: "CORS on the endpoint exposes only TSP envelopes, never store data"}

The endpoint accepts `POST` of opaque bytes, which needs a CORS preflight, and allows no credentials (cookies or HTTP authentication). Every request is authenticated by its TSP envelope and nothing else. `tcp`, `tls` and `quic` endpoints stay optional for native peers.
