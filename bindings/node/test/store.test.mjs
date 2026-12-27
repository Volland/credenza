// Owner store, ingest and DID import through the Node binding (m1-storage-ingest task 5.17),
// protocols, grants and policy (m1-protocols-grants-policy task 5.14), and the records API
// (m1-records-api task 7.1).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { core, ownerStoreCase, protocolGrantCase, recordsCase, RECORDS } from './helpers.mjs'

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

// @tg: [[openspec:language-bindings#Same API in every language]]
test('protocols and grants: install, write under it, issue, revoke, policy', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const r = protocolGrantCase(dir)
    assert.equal(r.installed.outcome, 'admitted')
    assert.equal(r.installed.witnessJson, '{"t":"owner"}')
    assert.equal(r.note.outcome, 'admitted')
    assert.equal(r.unrelated.stage, 'envelope')
    assert.equal(r.unrelated.rule, 'relationship-required')
    assert.equal(r.grant.result.outcome, 'admitted')
    assert.ok(r.grant.grantId.startsWith('zQm'))
    assert.equal(r.granted.outcome, 'admitted')
    assert.equal(r.granted.witnessJson, `{"ids":["${r.grant.grantId}"],"t":"grantChain"}`)
    assert.equal(r.revoked.outcome, 'admitted')
    assert.equal(r.afterRevoke.outcome, 'refused')
    assert.equal(r.afterRevoke.stage, 'admission')
    assert.equal(r.policy.outcome, 'admitted')
    assert.equal(r.denied.stage, 'admission')
    assert.equal(r.denied.rule, 'no-agent')
    assert.throws(() => core.protocolHash('not json'), (e) => e.code === 'DecodeError')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

// @tg: [[openspec:language-bindings#Same API in every language]]
test('records: write, query, read, subscribe until the grant is revoked', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const r = recordsCase(dir)
    const notes = [r.written[0].recordCid, r.written[2].recordCid]
    for (const w of r.written) assert.equal(w.outcome, 'admitted')
    assert.deepEqual(r.query.rows.map((row) => row.record.id), notes)
    assert.equal(r.query.total, 2)
    assert.equal(r.query.next, null)
    assert.ok(r.ownerQuery.rows.some((row) => row.record.id === r.written[1].recordCid))
    assert.equal(r.readPrivate, '{"error":"NotFound"}')
    assert.equal(r.readNote.row.record.id, notes[0])
    assert.equal(r.badLimit, '{"error":"InvalidQuery","field":"limit"}')
    assert.deepEqual(r.events, notes.map((n) => `{"id":"${n}","t":"deliver"}`))
    assert.deepEqual(r.afterRevoke, ['{"reason":"grant-revoked","t":"ended"}'])
    assert.equal(r.ended, true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('records errors are typed', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const store = core.Store.open(dir, 'did:example:owner', 'create')
    assert.throws(() => store.subscribe('{"t":"nope"}', null, null, 0), (e) => e.code === 'DecodeError')
    const sub = store.subscribe('', 'zQmnope', null, 0)
    assert.deepEqual(store.poll(sub, null, 0), ['{"error":"NoAuthority"}'])
    assert.deepEqual(JSON.parse(store.query('{}', null, null, 0)).rows, [])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

// @tg: [[openspec:language-bindings#Same API in every language]]
test('relay payloads and the relationship book', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const key = core.CompositeKey.generate()
    const did = core.OwnerDid.create('alice.example.org', key, core.CompositeKey.generate(), core.XWingKey.generate(), 1_800_000_000_000)
    const owner = did.did()
    const delegation = {
      issuer: owner,
      grantee: 'did:web:relay.example.org',
      scopeJson: '{"protocol":"P1","protocolPath":[],"actions":["process","read"],"validFrom":"2027-01-01T00:00:00Z"}',
    }
    const payload = JSON.parse(did.onboardPayload(key, delegation, 1_800_000_000_100).toString())
    assert.deepEqual(Object.keys(payload).sort(), ['didLog', 'grantWrite', 'importSignature'])
    assert.ok(did.offboardPayload(key, 'urn:cz:grant:x', 1_800_000_000_200).length > 0)

    const store = core.Store.open(dir, owner, 'create')
    assert.equal(store.relationshipState('did:example:bob'), 'none')
    const r = store.relationshipDecline('did:example:bob', null, 1_800_000_000_300)
    assert.equal(r.applied, false)
    assert.ok(r.rule)
    assert.ok(r.receipt)
    assert.equal(r.envelope, undefined)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

// @tg: [[openspec:language-bindings#Same API in every language]]
test('mailbox: pull, claim, release, ack and subscribe as owner and grantee', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'credenza-'))
  try {
    const NOW = 1_800_000_000_000
    const owner = core.CompositeKey.generate()
    const agent = core.CompositeKey.generate()
    const ownerDid = core.peerDid(owner.publicMultikey())
    const agentDid = core.peerDid(agent.publicMultikey())
    const store = core.Store.open(dir, ownerDid, 'create')
    for (const did of [ownerDid, agentDid]) {
      const source = core.DidSource.peer(did)
      store.importDid(source, { signer: ownerDid, signature: owner.sign(source.importRequest()) }, NOW)
    }
    const hash = core.protocolHash(RECORDS)
    store.installProtocol(owner, RECORDS, NOW + 1)
    const scope = JSON.stringify({ protocol: hash, protocolPath: ['note'], actions: ['read', 'process'], validFrom: '2027-01-01T00:00:00Z' })
    const grant = store.issueGrant(owner, { issuer: ownerDid, grantee: agentDid, scopeJson: scope }, null, NOW + 2).grantId
    const write = (p, n) => store.writeRecord(owner, {
      op: 'create',
      author: ownerDid,
      protocolUri: 'https://example.org/records',
      protocolHash: hash,
      path: [p],
      data: Buffer.from(JSON.stringify({ n })),
      dataFormat: 'application/json'
    }, null, NOW + 4 + n).recordCid
    const n1 = write('note', 1)
    const p1 = write('private', 2)
    const pulled = JSON.parse(store.mailboxPull(0, '', 50, grant, null, NOW + 10))
    assert.deepEqual(pulled.es.map((e) => e.hash), [n1])
    const ownerView = JSON.parse(store.mailboxPull(0, JSON.stringify({ protocol: hash }), 50, null, null, NOW + 10))
    assert.deepEqual(ownerView.es.map((e) => e.hash), [n1, p1])
    assert.equal(store.mailboxClaim(n1, 30000, grant, null, NOW + 20), `{"expires":${NOW + 30020},"t":"leased"}`)
    assert.equal(store.mailboxClaim(n1, 30000, null, null, NOW + 21), '{"rule":"lease-held","t":"error"}')
    assert.equal(store.mailboxRelease(n1, grant, null, NOW + 22), '{"t":"released"}')
    assert.equal(store.mailboxAck(JSON.stringify({ t: 'one', h: n1 }), grant, null, NOW + 23), '{"n":1,"t":"acked"}')
    const sub = JSON.parse(store.mailboxSubscribe(0, '', grant, null, NOW + 24))
    assert.equal(sub.ended, null)
    assert.deepEqual(sub.entries.map((e) => e.hash), [n1])
    assert.equal(store.mailboxPull(0, '', 50, 'zQmnope', null, NOW + 25), '{"rule":"no-authority","t":"error"}')
    assert.throws(() => store.mailboxPull(-1, '', 50, null, null, NOW), (e) => e.code === 'DecodeError')
    assert.throws(() => store.mailboxAck('{}', null, null, NOW), (e) => e.code === 'DecodeError')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
