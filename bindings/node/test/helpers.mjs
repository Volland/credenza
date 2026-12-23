// Shared test helpers: the addon, the conformance files and a test key-encryption key.
import { createRequire } from 'node:module'
import { randomBytes } from 'node:crypto'
import { readFileSync, existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const require = createRequire(import.meta.url)
export const core = require('../index.js')

const here = path.dirname(fileURLToPath(import.meta.url))
export const ROOT = path.resolve(here, '..', '..', '..')
const CONFORMANCE = path.join(ROOT, 'target', 'conformance')

export function expectedLines () {
  const file = path.join(CONFORMANCE, 'expected.jsonl')
  if (!existsSync(file)) throw new Error('run `cargo run -p cz-oracle --bin expected` first')
  return readFileSync(file, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l))
}

export function contexts () {
  return JSON.parse(readFileSync(path.join(CONFORMANCE, 'contexts.json'), 'utf8'))
}

/** A test key-encryption key (XOR with a random pad); a real host uses the OS keychain. */
export class Kek {
  constructor () { this.pad = randomBytes(32) }
  wrap (dek) { return Buffer.from(dek.map((b, i) => b ^ this.pad[i % 32])) }
  unwrap (wrapped) { return Buffer.from(wrapped.map((b, i) => b ^ this.pad[i % 32])) }
}

/** 2027-01-15T08:00:00Z. */
export const NOW = 1_800_000_000_000

/** Compiled inputs with protocol `P1`, whose type `note` anyone may create. */
export const NOTES = JSON.stringify({
  protocols: [{ hash: 'P1', rules: [{ path: ['note'], custody: 'node', actions: [{ who: { t: 'anyone' }, can: ['create'] }] }] }]
})

/**
 * The owner-store case (m1-storage-ingest task 5.17): a fresh composite key's did:peer:2 opens a
 * store under `dir`, imports its own DID, ingests one owner message twice and a malformed payload.
 */
export function ownerStoreCase (dir) {
  const key = core.CompositeKey.generate()
  const did = core.peerDid(key.publicMultikey())
  const store = core.Store.open(dir, did, 'create')
  const source = core.DidSource.peer(did)
  const imported = store.importDid(source, { signer: did, signature: key.sign(source.importRequest()) }, NOW)
  const message = JSON.stringify({
    op: 'create',
    author: did,
    protocol: { uri: 'https://example.com/protocols/notes', hash: 'P1' },
    path: ['note'],
    dateCreated: '2027-01-15T08:00:00Z'
  })
  const signed = core.signedMessage(message, key.signMessage(message))
  const inputs = core.Inputs.fromJson(NOTES)
  const admitted = store.ingest(signed, inputs, NOW)
  const existing = store.ingest(signed, inputs, NOW + 1)
  const refused = store.ingest(Buffer.from('not a message'), inputs, NOW)
  return { imported, admitted, existing, refused }
}

/** A protocol whose type `note` anyone related may create and `private` only grants open. */
export const PROTOCOL = JSON.stringify({
  '@context': 'urn:credenza:context:protocol:v1',
  type: 'CredenzaProtocol',
  uri: 'https://example.org/notes',
  structure: {
    note: { $actions: [{ who: 'anyone', can: ['create'] }], dataFormats: ['application/json'] },
    private: { $actions: [], dataFormats: ['application/json'] }
  }
})

/**
 * Protocols, grants and policy (m1-protocols-grants-policy task 5.14): the owner installs
 * `PROTOCOL` and a related agent writes under it; the owner issues a grant the agent writes under,
 * then revokes it; the owner's policy refuses the agent's next note.
 */
export function protocolGrantCase (dir) {
  const owner = core.CompositeKey.generate()
  const agent = core.CompositeKey.generate()
  const ownerDid = core.peerDid(owner.publicMultikey())
  const agentDid = core.peerDid(agent.publicMultikey())
  const store = core.Store.open(dir, ownerDid, 'create')
  for (const did of [ownerDid, agentDid]) {
    const source = core.DidSource.peer(did)
    store.importDid(source, { signer: ownerDid, signature: owner.sign(source.importRequest()) }, NOW)
  }
  const related = core.Inputs.fromJson(JSON.stringify({ relationships: [agentDid] }))
  const hash = core.protocolHash(PROTOCOL)
  const note = (path, grant, n) => {
    const data = Buffer.from(JSON.stringify({ n }))
    const m = {
      op: 'create',
      author: agentDid,
      protocol: { uri: 'https://example.org/notes', hash },
      path: [path],
      dateCreated: '2027-01-15T08:00:00Z',
      dataCid: core.dataCid(data),
      dataFormat: 'application/json'
    }
    if (grant) m.grant = grant
    const json = JSON.stringify(m)
    return core.signedMessage(json, agent.signMessage(json), data)
  }
  const r = { installed: store.installProtocol(owner, PROTOCOL, NOW + 1) }
  r.note = store.ingest(note('note', null, 1), related, NOW + 2)
  r.unrelated = store.ingest(note('note', null, 2), null, NOW + 3)
  const scope = JSON.stringify({ protocol: hash, protocolPath: ['private'], actions: ['create'], validFrom: '2027-01-01T00:00:00Z' })
  r.grant = store.issueGrant(owner, { issuer: ownerDid, grantee: agentDid, scopeJson: scope }, null, NOW + 4)
  r.granted = store.ingest(note('private', r.grant.grantId, 3), related, NOW + 5)
  r.revoked = store.revokeGrant(ownerDid, owner, r.grant.grantId, null, NOW + 6)
  r.afterRevoke = store.ingest(note('private', r.grant.grantId, 4), related, NOW + 7)
  const policy = JSON.stringify({
    '@context': 'urn:credenza:context:policy:v1',
    type: 'PolicyDocument',
    rules: [{ id: 'no-agent', stage: 'admission', deny: { senderIn: [agentDid] } }]
  })
  r.policy = store.writePolicy(owner, policy, NOW + 8)
  r.denied = store.ingest(note('note', null, 5), related, NOW + 9)
  return r
}
