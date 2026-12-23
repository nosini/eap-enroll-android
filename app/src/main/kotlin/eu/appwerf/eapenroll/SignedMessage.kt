package eu.appwerf.eapenroll

import java.security.MessageDigest

/**
 * The version 2 signed message (the server's docs/protocol.md, "Signed
 * message, version 2"), for credentials and requests with an SLH-DSA key
 * and for the server proof. ML-DSA and SLH-DSA keys sign the same bytes.
 */
object SignedMessage {
    enum class Purpose(internal val text: String, val exporterLabel: String) {
        /** By the current credential's keys. */
        REQUEST("request", "EXPORTER-eap-enroll-signature-v2"),

        /** By the new keys an enrollment or renewal registers. */
        NEW_KEY("new-key", "EXPORTER-eap-enroll-signature-v2"),

        /** By the server's key. */
        SERVER("server", "EXPORTER-eap-enroll-server-proof"),
    }

    const val EXPORTER_LENGTH = 64
    private const val LABEL = "eap-enroll signature v2"
    private const val PURPOSE_LENGTH = 16
    private const val HASH_LENGTH = 64

    /**
     * [exporter] is this connection's value for the purpose's label,
     * [certificate] the DER leaf the signer presented in the handshake (null
     * for a client without one), [newKeys] the hash from [newKeysHash] or
     * null, [body] the request's body as sent, and [path] the endpoint's
     * full path.
     */
    fun build(
        purpose: Purpose,
        exporter: ByteArray,
        certificate: ByteArray?,
        newKeys: ByteArray?,
        body: ByteArray?,
        method: String,
        path: String,
    ): ByteArray {
        require(exporter.size == EXPORTER_LENGTH) { "The TLS exporter must be $EXPORTER_LENGTH bytes" }
        require(newKeys == null || newKeys.size == HASH_LENGTH) { "The new keys' hash must be $HASH_LENGTH bytes" }
        return LABEL.toByteArray(Charsets.US_ASCII) + 0 +
            purpose.text.toByteArray(Charsets.US_ASCII).copyOf(PURPOSE_LENGTH) +
            exporter +
            (certificate?.let(::sha512) ?: ByteArray(HASH_LENGTH)) +
            (newKeys ?: ByteArray(HASH_LENGTH)) +
            sha512(body ?: ByteArray(0)) +
            "$method $path".toByteArray(Charsets.US_ASCII)
    }

    /**
     * Covers the values of `Key-Attestation`, `ML-DSA-Key` and `SLH-DSA-Key`
     * (decoded; null for an absent header), so each new key vouches for the
     * others. Null if there are none.
     */
    fun newKeysHash(attestation: ByteArray?, mlDsaKey: ByteArray?, slhDsaKey: ByteArray?): ByteArray? {
        val values = listOf(attestation, mlDsaKey, slhDsaKey)
        if (values.all { it == null }) return null
        val digest = MessageDigest.getInstance("SHA-512")
        for (value in values) {
            val size = value?.size ?: 0
            digest.update(ByteArray(4) { (size ushr (24 - 8 * it)).toByte() })
            value?.let(digest::update)
        }
        return digest.digest()
    }

    private fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}
