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
