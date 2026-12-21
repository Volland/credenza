// `node bindings/node/smoke.mjs`: one call of each kind through the built addon (task 7.4).
import { core, Kek } from './test/helpers.mjs'

const key = core.CompositeKey.generate()
core.verifyComposite(key.publicMultikey(), '{"hello":"world"}', key.sign('{"hello":"world"}'))
const kek = new Kek()
const again = core.CompositeKey.importWrapped(key.exportWrapped(kek), kek)
if (again.publicMultikey() !== key.publicMultikey()) throw new Error('wrapped round trip')
const xw = core.XWingKey.generate()
const opened = xw.open(Buffer.from('aad'), core.seal(xw.publicKey(), Buffer.from('aad'), Buffer.from('hi')))
if (opened.toString() !== 'hi') throw new Error('seal/open')
if (core.jcs('{"b":1,"a":2}') !== '{"a":2,"b":1}') throw new Error('jcs')
console.log('smoke ok')
