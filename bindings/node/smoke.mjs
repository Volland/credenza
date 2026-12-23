// `node bindings/node/smoke.mjs`: one call of each kind through the built addon (task 7.4).
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { core, Kek, ownerStoreCase, recordsCase } from './test/helpers.mjs'

const key = core.CompositeKey.generate()
core.verifyComposite(key.publicMultikey(), '{"hello":"world"}', key.sign('{"hello":"world"}'))
const kek = new Kek()
const again = core.CompositeKey.importWrapped(key.exportWrapped(kek), kek)
if (again.publicMultikey() !== key.publicMultikey()) throw new Error('wrapped round trip')
const xw = core.XWingKey.generate()
const opened = xw.open(Buffer.from('aad'), core.seal(xw.publicKey(), Buffer.from('aad'), Buffer.from('hi')))
if (opened.toString() !== 'hi') throw new Error('seal/open')
if (core.jcs('{"b":1,"a":2}') !== '{"a":2,"b":1}') throw new Error('jcs')
const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
try {
  const r = ownerStoreCase(dir)
  if (r.admitted.outcome !== 'admitted' || r.existing.outcome !== 'existing' || r.refused.rule !== 'malformed-message') {
    throw new Error(`owner store: ${JSON.stringify(r)}`)
  }
  const q = recordsCase(path.join(dir, 'records'))
  if (q.query.total !== 2 || q.afterRevoke[0] !== '{"reason":"grant-revoked","t":"ended"}') {
    throw new Error(`records: ${JSON.stringify(q)}`)
  }
} finally {
  rmSync(dir, { recursive: true, force: true })
}
console.log('smoke ok')
