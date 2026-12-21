// Errors reject with a JS Error whose `code` is the facade variant name; panics do not cross
// (m0-bindings task 4.3).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { core, Kek } from './helpers.mjs'

// @tg: [[openspec:language-bindings#Errors are typed and panics do not cross]]
test('malformed signature is typed', () => {
  const key = core.CompositeKey.generate()
  assert.throws(() => core.verifyComposite(key.publicMultikey(), '{}', 'not a signature'),
    (e) => e instanceof Error && e.code === 'MalformedSignature')
})

test('tampered payload is SignatureInvalid', () => {
  const key = core.CompositeKey.generate()
  const sig = key.sign('{"a":1}')
  assert.throws(() => core.verifyComposite(key.publicMultikey(), '{"a":2}', sig),
    (e) => e.code === 'SignatureInvalid')
})

test('wrong key-encryption key is KeyUnwrapFailed', () => {
  const blob = core.XWingKey.generate().exportWrapped(new Kek())
  assert.throws(() => core.XWingKey.importWrapped(blob, new Kek()), (e) => e.code === 'KeyUnwrapFailed')
})

// A host callback's own exception is the host's error: it propagates unchanged (napi-rs rethrows the
// pending exception; UniFFI hosts get InternalError instead). See m0-bindings design, "As built".
test('a throwing host callback rethrows the host exception', () => {
  const key = core.CompositeKey.generate()
  const broken = { wrap () { throw new Error('keystore locked') }, unwrap (w) { return w } }
  assert.throws(() => key.exportWrapped(broken), { message: 'keystore locked' })
})

// @tg: verifies:: [[openspec:language-bindings#Errors are typed and panics do not cross#Injected panic]]
test('injected panic rejects with InternalError and no payload', { skip: typeof core.panicForTest !== 'function' && 'build with --features test-panic' }, () => {
  assert.throws(() => core.panicForTest(), (e) => {
    assert.equal(e.code, 'InternalError')
    assert.ok(!e.message.includes('secret payload'), e.message)
    return true
  })
})
