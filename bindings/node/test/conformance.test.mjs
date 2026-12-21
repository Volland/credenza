// Every conformance case through the Node binding equals the Rust core (m0-bindings task 6.3).
// Prints `ran=<N> mismatches=0`.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { core, expectedLines, contexts } from './helpers.mjs'

const part = (c, k) => JSON.stringify(c[k])
const lowerFirst = (s) => s.charAt(0).toLowerCase() + s.slice(1)

function oracleAnswer (c) {
  let out
  switch (c.kind) {
    case 'decide': {
      const s = core.State.fromJson(part(c, 'state'))
      const p = core.Policy.fromJson(part(c, 'policy'))
      const m = core.Message.fromJson(part(c, 'message'))
      out = `{"decision":${core.decide(s, p, m).toJson()},"wf":${core.policyWf(p)}}`
      break
    }
    case 'route': {
      const s = core.State.fromJson(part(c, 'state'))
      const p = core.Policy.fromJson(part(c, 'policy'))
      const m = core.Message.fromJson(part(c, 'message'))
      out = `{"outcome":${core.route(c.host, s, p, m).toJson()}}`
      break
    }
    case 'visible': {
      const s = core.State.fromJson(part(c, 'state'))
      const g = core.Grant.fromJson(part(c, 'grant'))
      const r = core.Record.fromJson(part(c, 'record'))
      out = JSON.stringify({ visible: core.visible(s, g, r, c.at) })
      break
    }
    case 'accept':
      if (c.composite) {
        out = JSON.stringify({ accepted: core.acceptComposite(c.composite.ed25519, c.composite.mlDsa65) })
      } else {
        let inbound
        try {
          inbound = { ok: core.acceptInbound(c.required, part(c, 'proofs')) }
        } catch (e) {
          inbound = { error: lowerFirst(e.code) }
        }
        out = JSON.stringify({ inbound })
      }
      break
    default:
      throw new Error(`unknown kind ${c.kind}`)
  }
  return core.jcs(out)
}

function jsonldAnswer (line, pins, store) {
  const limits = core.defaultLimits()
  const options = { base: line.base ?? undefined, expandContext: line.expandContext ?? undefined, jsonLd10: line.jsonLd10 }
  try {
    const ds = core.expand(line.input, pins, store, limits, options)
    const nquads = core.canonicalize(ds, line.hash, limits)
    return { nquadsSha256: createHash('sha256').update(nquads).digest('hex') }
  } catch (e) {
    return { error: e.code }
  }
}

// @tg: verifies:: [[openspec:language-bindings#Bindings return what the core returns#Corpus through every binding]]
test('conformance corpus', () => {
  const lines = expectedLines()
  const docs = contexts()
  let pins = core.PinManifest.builtin()
  for (const [url, text] of Object.entries(docs)) {
    pins = pins.withPin(url, createHash('sha256').update(text).digest('hex'))
  }
  const store = { get: (url) => (url in docs ? Buffer.from(docs[url]) : null) }
  let ran = 0
  const mismatches = []
  for (const line of lines) {
    const got = line.suite === 'oracle' ? oracleAnswer(line.case) : jsonldAnswer(line, pins, store)
    try { assert.deepEqual(got, line.expected) } catch { mismatches.push([line.id, got, line.expected]) }
    ran++
  }
  console.log(`ran=${ran} mismatches=${mismatches.length}`)
  assert.equal(ran, lines.length)
  assert.deepEqual(mismatches.slice(0, 5), [])
})
