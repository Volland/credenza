// The smoke case on an Android device or emulator (m0-bindings task 7.2): sign and verify, key wrap
// round trip, seal and open, through the AAR's libcredenza_ffi.so for the device's ABI.
package io.credenza

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.credenza_ffi.*

/** A test key-encryption key (XOR with a random pad); a real app uses the Android Keystore. */
private class PadKek : KeyEncryptionKey {
    private val pad = ByteArray(32).also { SecureRandom().nextBytes(it) }
    override fun wrap(dek: ByteArray): ByteArray = ByteArray(dek.size) { (dek[it].toInt() xor pad[it % 32].toInt()).toByte() }
    override fun unwrap(wrapped: ByteArray): ByteArray = wrap(wrapped)
}

@RunWith(AndroidJUnit4::class)
class SmokeTest {
    // @tg: verifies:: [[openspec:language-bindings#Every target platform builds and passes a smoke test#Android emulator smoke test]]
    @Test
    fun smoke() {
        val key = CompositeKey.generate()
        val payload = """{"hello":"world"}"""
        verifyComposite(key.publicMultikey(), payload, key.sign(payload))
        val kek = PadKek()
        assertEquals(key.publicMultikey(), CompositeKey.importWrapped(key.exportWrapped(kek), kek).publicMultikey())
        val xw = XWingKey.generate()
        val aad = "aad".toByteArray()
        assertArrayEquals("hi".toByteArray(), xw.open(aad, seal(xw.publicKey(), aad, "hi".toByteArray())))
        val e = assertThrows(CredenzaException.MalformedSignature::class.java) {
            verifyComposite(key.publicMultikey(), "{}", "u")
        }
        assertEquals("MalformedSignature", e.code)
    }
}
