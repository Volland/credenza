// Owner store, ingest and DID import through the Kotlin binding (m1-storage-ingest task 5.17).
package io.credenza

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.credenza_ffi.*

/** 2027-01-15T08:00:00Z. */
private const val NOW = 1_800_000_000_000L

/** Compiled inputs with protocol `P1`, whose type `note` anyone may create. */
private const val NOTES = """{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node","actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"""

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
}
