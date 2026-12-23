// Owner store, ingest and DID import through the Node binding (m1-storage-ingest task 5.17).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { core, ownerStoreCase } from './helpers.mjs'

// @tg: [[openspec:language-bindings#Same API in every language]]
test('owner store: import own DID, admit, re-ingest, refuse malformed', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const r = ownerStoreCase(dir)
    assert.equal(r.imported.outcome, 'imported')
    assert.equal(r.imported.records.length, 1)
    assert.equal(r.admitted.outcome, 'admitted')
    assert.equal(r.admitted.witnessJson, '{"t":"owner"}')
    assert.equal(r.existing.outcome, 'existing')
    assert.equal(r.existing.recordCid, r.admitted.recordCid)
    assert.equal(r.refused.outcome, 'refused')
    assert.equal(r.refused.stage, 'admission')
    assert.equal(r.refused.rule, 'malformed-message')
    assert.ok(r.refused.receipt)
    assert.equal(r.refused.recordCid, undefined)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('store errors are typed', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    assert.throws(() => core.Store.open(dir, 'did:example:nobody', 'write'), (e) => e.code === 'OwnerNotFound')
    const store = core.Store.open(dir, 'did:example:owner', 'create')
    assert.equal(store.ownerVid(), 'did:example:owner')
    assert.throws(() => core.Inputs.fromJson('{"protocol":[]}'), (e) => e.code === 'DecodeError')
    const source = core.DidSource.peer('did:peer:2.Anot-a-key')
    assert.throws(() => store.importDid(source, { signer: 'did:example:owner', signature: 'u' }, 0),
      (e) => e.code === 'DidInvalid')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
