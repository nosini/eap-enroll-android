package eu.appwerf.eapenroll

import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * SLH-DSA against OpenSSL 3.5: the expected values are its public key and
 * the SHA-256 of its deterministic signature for the same seeds, message
 * and context string.
 */
class SlhDsaTest {
    /** A counter, not a key anyone uses. */
    private val seeds = ByteArray(96) { it.toByte() }
    private val message = "eap-enroll SLH-DSA test".toByteArray()
    private val context = "eap-enroll test".toByteArray()

    @Test
    fun matchesOpenSsl() {
        val root = "42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176"
        val key = SlhDsa.keyPair(seeds)
        assertEquals(root, key.publicKey.copyOfRange(32, 64).hex())
        assertArrayEquals(seeds + key.publicKey.copyOfRange(32, 64), key.privateKey)
        val signature = SlhDsa.signDeterministic(key.privateKey, message, context)
        assertEquals(SlhDsa.SIGNATURE_LENGTH, signature.size)
        assertEquals(
            "922f75abc8918d8c0fbd93f8dd25f138c22c8fc037c2741cc01171161f6979ad",
            MessageDigest.getInstance("SHA-256").digest(signature).hex(),
        )
        assertTrue(SlhDsa.verify(key.publicKey, message, signature, context))
    }

    @Test
    fun refusesAnythingChanged() {
        val key = SlhDsa.generateKeyPair()
        val signature = SlhDsa.sign(key.privateKey, message, context)
        assertTrue(SlhDsa.verify(key.publicKey, message, signature, context))

        assertFalse(SlhDsa.verify(key.publicKey, message + 0, signature, context))
        assertFalse(SlhDsa.verify(key.publicKey, message, signature))
        assertFalse(SlhDsa.verify(SlhDsa.generateKeyPair().publicKey, message, signature, context))
        assertFalse(SlhDsa.verify(key.publicKey, message, signature.copyOf(signature.size - 1), context))
        assertFalse(SlhDsa.verify(key.publicKey, message, signature + 0, context))
        // The randomizer, the FORS part, each hypertree layer and the last byte.
        val layers = (0 until 17).map { 32 + 35 * 10 * 32 + it * (67 + 4) * 32 }
        for (at in listOf(0, 32, 5000) + layers + (signature.size - 1)) {
            val changed = signature.copyOf()
            changed[at] = (changed[at].toInt() xor 1).toByte()
            assertFalse("byte $at", SlhDsa.verify(key.publicKey, message, changed, context))
        }
    }

    @Test
    fun signaturesAreRandomized() {
        val key = SlhDsa.generateKeyPair()
        val first = SlhDsa.sign(key.privateKey, message)
        val second = SlhDsa.sign(key.privateKey, message)
        assertFalse(first.contentEquals(second))
        assertTrue(SlhDsa.verify(key.publicKey, message, second))
    }

    @Test
    fun aDamagedPrivateKeyMakesNoSignature() {
        val key = SlhDsa.generateKeyPair()
        val damaged = key.privateKey.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows(java.security.GeneralSecurityException::class.java) {
            SlhDsa.sign(damaged, message)
        }
    }

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
}
