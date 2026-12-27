// Owner store, ingest and DID import through the Kotlin binding (m1-storage-ingest task 5.17),
// protocols, grants and policy (m1-protocols-grants-policy task 5.14), and the records API
// (m1-records-api task 7.1).
package io.credenza

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.credenza_ffi.*

/** 2027-01-15T08:00:00Z. */
private const val NOW = 1_800_000_000_000L

/** Compiled inputs with protocol `P1`, whose type `note` anyone may create. */
private const val NOTES = """{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node","actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"""

/** A protocol whose type `note` anyone related may create and `private` only grants open. */
private val PROTOCOL = """{"@context":"urn:credenza:context:protocol:v1","type":"CredenzaProtocol","uri":"https://example.org/notes","structure":{"note":{"${'$'}actions":[{"who":"anyone","can":["create"]}],"dataFormats":["application/json"]},"private":{"${'$'}actions":[],"dataFormats":["application/json"]}}}"""

/** A protocol whose types only the owner writes; grants open `note` to readers. */
private val RECORDS = """{"@context":"urn:credenza:context:protocol:v1","type":"CredenzaProtocol","uri":"https://example.org/records","structure":{"note":{"${'$'}actions":[],"dataFormats":["application/json"]},"private":{"${'$'}actions":[],"dataFormats":["application/json"]}}}"""

class StoreTest {
    // @tg: [[openspec:language-bindings#Same API in every language]]
    @Test
    fun ownerStoreCase() {
        val root = Files.createTempDirectory("credenza-").toFile()
        try {
            val key = CompositeKey.generate()
            val did = peerDid(key.publicMultikey())
            val store = Store.open(root.path, did, OpenMode.CREATE)
            val source = DidSource.peer(did)
            val imported = store.importDid(source, OwnerSignature(did, key.sign(source.importRequest())), NOW)
            assertEquals(ImportOutcome.IMPORTED, imported.outcome)
            assertEquals(1, imported.records.size)
            val message = """{"op":"create","author":"$did","protocol":{"uri":"https://example.com/protocols/notes","hash":"P1"},"path":["note"],"dateCreated":"2027-01-15T08:00:00Z"}"""
            val signed = signedMessage(message, key.signMessage(message), null)
            val inputs = Inputs.fromJson(NOTES)
            val admitted = store.ingest(signed, inputs, NOW)
            assertEquals(IngestOutcome.ADMITTED, admitted.outcome)
            assertEquals("""{"t":"owner"}""", admitted.witnessJson)
            val existing = store.ingest(signed, inputs, NOW + 1)
            assertEquals(IngestOutcome.EXISTING, existing.outcome)
            assertEquals(admitted.recordCid, existing.recordCid)
            val refused = store.ingest("not a message".toByteArray(), inputs, NOW)
            assertEquals(IngestOutcome.REFUSED, refused.outcome)
            assertEquals("admission", refused.stage)
            assertEquals("malformed-message", refused.rule)
            assertNotNull(refused.receipt)
            assertNull(refused.recordCid)
            store.destroy()
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun storeErrorsAreTyped() {
        val root = Files.createTempDirectory("credenza-").toFile()
        try {
            val e = assertThrows(CredenzaException.OwnerNotFound::class.java) {
                Store.open(root.path, "did:example:nobody", OpenMode.WRITE)
            }
            assertEquals("OwnerNotFound", e.code)
            val store = Store.open(root.path, "did:example:owner", OpenMode.CREATE)
            assertEquals("did:example:owner", store.ownerVid())
            val decode = assertThrows(CredenzaException::class.java) { Inputs.fromJson("""{"protocol":[]}""") }
            assertEquals("DecodeError", errorCode(decode))
            val bad = assertThrows(CredenzaException::class.java) {
                store.importDid(DidSource.peer("did:peer:2.Anot-a-key"), OwnerSignature("did:example:owner", "u"), 0L)
            }
            assertEquals("DidInvalid", errorCode(bad))
            store.destroy()
        } finally {
            root.deleteRecursively()
        }
    }

    // @tg: [[openspec:language-bindings#Same API in every language]]
    @Test
    fun protocolGrantCase() {
        val root = Files.createTempDirectory("credenza-").toFile()
        try {
            val owner = CompositeKey.generate()
            val agent = CompositeKey.generate()
            val ownerDid = peerDid(owner.publicMultikey())
            val agentDid = peerDid(agent.publicMultikey())
            val store = Store.open(root.path, ownerDid, OpenMode.CREATE)
            for (did in listOf(ownerDid, agentDid)) {
                val source = DidSource.peer(did)
                store.importDid(source, OwnerSignature(ownerDid, owner.sign(source.importRequest())), NOW)
            }
            val related = Inputs.fromJson("""{"relationships":["$agentDid"]}""")
            val hash = protocolHash(PROTOCOL)
            fun note(path: String, grant: String?, n: Int): ByteArray {
                val data = """{"n":$n}""".toByteArray()
                val g = if (grant == null) "" else ""","grant":"$grant""""
                val m = """{"op":"create","author":"$agentDid","protocol":{"uri":"https://example.org/notes","hash":"$hash"},"path":["$path"],"dateCreated":"2027-01-15T08:00:00Z","dataCid":"${dataCid(data)}","dataFormat":"application/json"$g}"""
                return signedMessage(m, agent.signMessage(m), data)
            }
            val installed = store.installProtocol(owner, PROTOCOL, NOW + 1)
            assertEquals(IngestOutcome.ADMITTED, installed.outcome)
            assertEquals("""{"t":"owner"}""", installed.witnessJson)
            assertEquals(IngestOutcome.ADMITTED, store.ingest(note("note", null, 1), related, NOW + 2).outcome)
            val unrelated = store.ingest(note("note", null, 2), null, NOW + 3)
            assertEquals("relationship-required", unrelated.rule)
            val scope = """{"protocol":"$hash","protocolPath":["private"],"actions":["create"],"validFrom":"2027-01-01T00:00:00Z"}"""
            val grant = store.issueGrant(owner, GrantSpec(ownerDid, agentDid, scope, null), null, NOW + 4)
            assertEquals(IngestOutcome.ADMITTED, grant.result.outcome)
            assertTrue(grant.grantId.startsWith("zQm"))
            val granted = store.ingest(note("private", grant.grantId, 3), related, NOW + 5)
            assertEquals("""{"ids":["${grant.grantId}"],"t":"grantChain"}""", granted.witnessJson)
            assertEquals(IngestOutcome.ADMITTED, store.revokeGrant(ownerDid, owner, grant.grantId, null, NOW + 6).outcome)
            val afterRevoke = store.ingest(note("private", grant.grantId, 4), related, NOW + 7)
            assertEquals(IngestOutcome.REFUSED, afterRevoke.outcome)
            assertEquals("admission", afterRevoke.stage)
            val policy = """{"@context":"urn:credenza:context:policy:v1","type":"PolicyDocument","rules":[{"id":"no-agent","stage":"admission","deny":{"senderIn":["$agentDid"]}}]}"""
            assertEquals(IngestOutcome.ADMITTED, store.writePolicy(owner, policy, NOW + 8).outcome)
            assertEquals("no-agent", store.ingest(note("note", null, 5), related, NOW + 9).rule)
            val bad = assertThrows(CredenzaException::class.java) { protocolHash("not json") }
            assertEquals("DecodeError", errorCode(bad))
            store.destroy()
        } finally {
            root.deleteRecursively()
        }
    }

    // @tg: [[openspec:language-bindings#Same API in every language]]
    @Test
    fun recordsCase() {
        val root = Files.createTempDirectory("credenza-").toFile()
        try {
            val owner = CompositeKey.generate()
            val agent = CompositeKey.generate()
            val ownerDid = peerDid(owner.publicMultikey())
            val agentDid = peerDid(agent.publicMultikey())
            val store = Store.open(root.path, ownerDid, OpenMode.CREATE)
            for (did in listOf(ownerDid, agentDid)) {
                val source = DidSource.peer(did)
                store.importDid(source, OwnerSignature(ownerDid, owner.sign(source.importRequest())), NOW)
            }
            val hash = protocolHash(RECORDS)
            assertEquals(IngestOutcome.ADMITTED, store.installProtocol(owner, RECORDS, NOW + 1).outcome)
            val scope = """{"protocol":"$hash","protocolPath":["note"],"actions":["read"],"validFrom":"2027-01-01T00:00:00Z"}"""
            val grant = store.issueGrant(owner, GrantSpec(ownerDid, agentDid, scope, null), null, NOW + 2).grantId
            val sub = store.subscribe("", grant, null, NOW + 3)
            fun write(path: String, n: Int): String {
                val w = RecordWrite(
                    RecordOp.CREATE, ownerDid, "https://example.org/records", hash, listOf(path),
                    null, null, null, """{"n":$n}""".toByteArray(), "application/json",
                )
                val r = store.writeRecord(owner, w, null, NOW + 4 + n)
                assertEquals(IngestOutcome.ADMITTED, r.outcome)
                return r.recordCid!!
            }
            val n1 = write("note", 1)
            val p1 = write("private", 2)
            val n2 = write("note", 3)
            val page = store.query("""{"limit":10}""", grant, null, NOW + 10)
            assertTrue(page, page.contains(n1) && page.contains(n2) && !page.contains(p1))
            assertTrue(page, page.contains(""""total":2"""))
            assertTrue(store.query("{}", null, null, NOW + 10).contains(p1))
            assertEquals("""{"error":"NotFound"}""", store.read(p1, grant, null, NOW + 10))
            assertTrue(store.read(n1, grant, null, NOW + 10).startsWith("""{"row":"""))
            assertEquals("""{"error":"InvalidQuery","field":"limit"}""", store.query("""{"limit":0}""", grant, null, NOW + 10))
            assertEquals(
                listOf("""{"id":"$n1","t":"deliver"}""", """{"id":"$n2","t":"deliver"}"""),
                store.poll(sub, null, NOW + 10),
            )
            store.revokeGrant(ownerDid, owner, grant, null, NOW + 11)
            write("note", 9)
            assertEquals(listOf("""{"reason":"grant-revoked","t":"ended"}"""), store.poll(sub, null, NOW + 20))
            assertTrue(sub.isEnded())
            val bad = assertThrows(CredenzaException::class.java) { store.subscribe("""{"t":"nope"}""", null, null, NOW) }
            assertEquals("DecodeError", errorCode(bad))
            sub.destroy()
            store.destroy()
        } finally {
            root.deleteRecursively()
        }
    }

    // @tg: [[openspec:language-bindings#Same API in every language]]
    @Test
    fun mailboxCase() {
        val root = Files.createTempDirectory("credenza-").toFile()
        try {
            val owner = CompositeKey.generate()
            val agent = CompositeKey.generate()
            val ownerDid = peerDid(owner.publicMultikey())
            val agentDid = peerDid(agent.publicMultikey())
            val store = Store.open(root.path, ownerDid, OpenMode.CREATE)
            for (did in listOf(ownerDid, agentDid)) {
                val source = DidSource.peer(did)
                store.importDid(source, OwnerSignature(ownerDid, owner.sign(source.importRequest())), NOW)
            }
            val hash = protocolHash(RECORDS)
            store.installProtocol(owner, RECORDS, NOW + 1)
            val scope = """{"protocol":"$hash","protocolPath":["note"],"actions":["read","process"],"validFrom":"2027-01-01T00:00:00Z"}"""
            val grant = store.issueGrant(owner, GrantSpec(ownerDid, agentDid, scope, null), null, NOW + 2).grantId
            fun write(path: String, n: Int): String {
                val w = RecordWrite(
                    RecordOp.CREATE, ownerDid, "https://example.org/records", hash, listOf(path),
                    null, null, null, """{"n":$n}""".toByteArray(), "application/json",
                )
                return store.writeRecord(owner, w, null, NOW + 4 + n).recordCid!!
            }
            val n1 = write("note", 1)
            val p1 = write("private", 2)
            val pulled = store.mailboxPull(0uL, "", 50uL, grant, null, NOW + 10)
            assertTrue(pulled, pulled.contains(n1) && !pulled.contains(p1))
            assertTrue(store.mailboxPull(0uL, """{"protocol":"$hash"}""", 50uL, null, null, NOW + 10).contains(p1))
            assertEquals("""{"expires":${NOW + 30020},"t":"leased"}""", store.mailboxClaim(n1, 30000uL, grant, null, NOW + 20))
            assertEquals("""{"rule":"lease-held","t":"error"}""", store.mailboxClaim(n1, 30000uL, null, null, NOW + 21))
            assertEquals("""{"t":"released"}""", store.mailboxRelease(n1, grant, null, NOW + 22))
            assertEquals("""{"n":1,"t":"acked"}""", store.mailboxAck("""{"t":"one","h":"$n1"}""", grant, null, NOW + 23))
            val sub = store.mailboxSubscribe(0uL, "", grant, null, NOW + 24)
            assertTrue(sub, sub.contains(n1) && sub.contains(""""ended":null"""))
            assertEquals("""{"rule":"no-authority","t":"error"}""", store.mailboxPull(0uL, "", 50uL, "zQmnope", null, NOW + 25))
            val bad = assertThrows(CredenzaException::class.java) { store.mailboxAck("{}", null, null, NOW) }
            assertEquals("DecodeError", errorCode(bad))
            store.destroy()
        } finally {
            root.deleteRecursively()
        }
    }
}
