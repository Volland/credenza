// Shared test support: the repository root, a test key-encryption key, the code of a thrown error.
package io.credenza

import java.io.File
import java.security.SecureRandom
import uniffi.credenza_ffi.CredenzaException
import uniffi.credenza_ffi.KeyEncryptionKey

val repoRoot = File(System.getProperty("credenza.root") ?: error("credenza.root is not set"))

/** A test key-encryption key (XOR with a random pad); a real app uses the Android Keystore. */
class TestKek : KeyEncryptionKey {
    private val pad = ByteArray(32).also { SecureRandom().nextBytes(it) }
    override fun wrap(dek: ByteArray): ByteArray = ByteArray(dek.size) { (dek[it].toInt() xor pad[it % 32].toInt()).toByte() }
    override fun unwrap(wrapped: ByteArray): ByteArray = wrap(wrapped)
}

/** The `code` field of a thrown `CredenzaException` (every variant carries `code` and `message`). */
fun errorCode(e: Throwable): String? =
    if (e is CredenzaException) e.javaClass.getMethod("getCode").invoke(e) as String else null
