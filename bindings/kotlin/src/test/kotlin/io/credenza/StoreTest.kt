// Owner store, ingest and DID import through the Kotlin binding (m1-storage-ingest task 5.17), and
// protocols, grants and policy (m1-protocols-grants-policy task 5.14).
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
}
