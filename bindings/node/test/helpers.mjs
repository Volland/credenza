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
