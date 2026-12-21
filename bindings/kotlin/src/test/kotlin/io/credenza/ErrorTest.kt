// Errors cross as typed Kotlin exceptions whose `code` is the variant name, and the smoke case.
package io.credenza

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.credenza_ffi.*

class ErrorTest {
    @Test
    fun malformedSignatureIsTyped() {
        val key = CompositeKey.generate()
        val e = assertThrows(CredenzaException.MalformedSignature::class.java) {
            verifyComposite(key.publicMultikey(), "{}", "u")
        }
        assertEquals("MalformedSignature", e.code)
    }

    @Test
    fun wrongKeyEncryptionKeyIsKeyUnwrapFailed() {
        val blob = XWingKey.generate().exportWrapped(TestKek())
        val e = assertThrows(CredenzaException::class.java) { XWingKey.importWrapped(blob, TestKek()) }
        assertEquals("KeyUnwrapFailed", errorCode(e))
    }

    @Test
    fun smoke() {
        val key = CompositeKey.generate()
        val payload = """{"hello":"world"}"""
        verifyComposite(key.publicMultikey(), payload, key.sign(payload))
        val kek = TestKek()
        assertEquals(key.publicMultikey(), CompositeKey.importWrapped(key.exportWrapped(kek), kek).publicMultikey())
        val xw = XWingKey.generate()
        val aad = "aad".toByteArray()
        assertArrayEquals("hi".toByteArray(), xw.open(aad, seal(xw.publicKey(), aad, "hi".toByteArray())))
    }
}
