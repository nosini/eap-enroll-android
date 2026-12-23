package eu.appwerf.eapenroll

import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The version 2 message against the test vectors in the server's docs/protocol.md. */
class SignedMessageTest {
    private val exporter = ByteArray(64) { it.toByte() }
    private val key = SlhDsa.keyPair(ByteArray(96) { it.toByte() })
    private val body = "TUlJQg==".toByteArray()

    private fun check(message: ByteArray, expected: String, signatureHash: String) {
        assertEquals(expected, Hex.encode(message))
        val signature = SlhDsa.signDeterministic(key.privateKey, message, ByteArray(0))
        assertEquals(signatureHash, Hex.encode(MessageDigest.getInstance("SHA-256").digest(signature)))
    }

    @Test
    fun renewal() = check(
        SignedMessage.build(
            SignedMessage.Purpose.REQUEST, exporter, "client certificate".toByteArray(),
            SignedMessage.newKeysHash(
                "attestation chain".toByteArray(), "ML-DSA key chain".toByteArray(), key.publicKey,
            ),
            body, "POST", "/.well-known/est/device/simplereenroll",
        ),
            "6561702d656e726f6c6c207369676e6174757265207632007265717565737400000000000000000000010203" +
            "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f" +
            "303132333435363738393a3b3c3d3e3faf077d55ba93d17a0b8db74ae34936605cb93b0e2f914d4af4e60719" +
            "621fbaa887aae24db3e9a02248f5f5db38fb5d6aa44cc6f1ff1dcc454a0bd1fbd9d55394780552e7caaec5be" +
            "1e9e3fafb98bbb56f14b2306bdb4aeaedec06914e0353f9d9449d7a59b88fa850c7c2da361075d11c1abb66d" +
            "c770e8d299d88c27bb85e02ed71706aae611d591ea9ad06ee71b5c03e14dac0271880e7dd8bcdc1bf0cbf9a9" +
            "ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3294745370cf7e427504f5354202f2e77656c6c2d" +
            "6b6e6f776e2f6573742f6465766963652f73696d706c657265656e726f6c6c",
        "b9b3b63bb9cbb4bd5a3f7cc2897811eacef1be28c2fb8da38057277fca3335c2",
    )

    @Test
    fun setup() = check(
        SignedMessage.build(
            SignedMessage.Purpose.NEW_KEY, exporter, null, SignedMessage.newKeysHash(null, null, key.publicKey),
            body, "POST", "/.well-known/est/device/simpleenroll",
        ),
            "6561702d656e726f6c6c207369676e6174757265207632006e65772d6b657900000000000000000000010203" +
            "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f" +
            "303132333435363738393a3b3c3d3e3f00000000000000000000000000000000000000000000000000000000" +
            "000000000000000000000000000000000000000000000000000000000000000000000000f4b9e67fa9473610" +
            "80b0a7b9a37cc158705babcb8834aaa9751be531ed6c7cf658ee61b6b3fdbedb4ff6e78d8a25fced1cf9c78a" +
            "17772aaea79ff36630fe09cbd71706aae611d591ea9ad06ee71b5c03e14dac0271880e7dd8bcdc1bf0cbf9a9" +
            "ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3294745370cf7e427504f5354202f2e77656c6c2d" +
            "6b6e6f776e2f6573742f6465766963652f73696d706c65656e726f6c6c",
        "43481e267c005b54954088ff63a3d2cd9b36bec6985a09f521797ec6c7730559",
    )

    @Test
    fun serverProof() = check(
        SignedMessage.build(
            SignedMessage.Purpose.SERVER, exporter, "server certificate".toByteArray(), null,
            null, "POST", "/.well-known/est/server/proof",
        ),
            "6561702d656e726f6c6c207369676e6174757265207632007365727665720000000000000000000000010203" +
            "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f" +
            "303132333435363738393a3b3c3d3e3f5de467f4a21e590767a7913c191f2408c7fc4fa38d5387e6450a57d5" +
            "7cdec70dc54060231dad2e081ddbd992928a858f70fdbf34424ba81f6bd3b1a7ad3c7b860000000000000000" +
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
            "000000000000000000000000cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e504f5354202f2e77656c6c2d" +
            "6b6e6f776e2f6573742f7365727665722f70726f6f66",
        "7cc745a87a7d0493f5279f6278652341e1d6bf1f91fdb1f7940b3233dc066c51",
    )

    @Test
    fun withoutNewKeysThereIsNoHash() {
        assertNull(SignedMessage.newKeysHash(null, null, null))
        val message = SignedMessage.build(
            SignedMessage.Purpose.REQUEST, exporter, null, null, null, "GET", "/.well-known/est/wifi/profile",
        )
        assertArrayEquals(ByteArray(128), message.copyOfRange(24 + 16 + 64, 24 + 16 + 64 + 128))
    }
}
