package eu.appwerf.eapenroll

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.math.BigInteger
import java.net.HttpURLConnection
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * An error answer from the enrollment server. [message] is the server's
 * text, meant for logs. [reason] is the machine-readable reason from the
 * `Enroll-Error` header (for example `user_disabled`), if the server sent one.
 */
class EstException(
    val status: Int,
    message: String,
    val retryAfterSeconds: Long? = null,
    val reason: String? = null,
) : IOException("HTTP $status${reason?.let { " ($it)" }.orEmpty()}: $message")

/** Signs a request signature message (the server's `signedMessage`) with an ML-DSA key. */
fun interface MlDsaSigner {
    fun sign(message: ByteArray): ByteArray
}

/** A new ML-DSA key registered with a device credential: its chain and its signer. */
class NewMlDsaKey(val chain: List<ByteArray>, val signer: MlDsaSigner)

/** Exports the TLS keying material that binds a request signature to its connection. */
fun interface TlsExporter {
    /** The 32-byte exporter for the request signature label, once the handshake is done. */
    fun export(socket: SSLSocket): ByteArray
}

/** Refuses TLS session tickets on a freshly created socket, before its handshake. */
fun interface SessionTicketRefuser {
    fun refuse(socket: SSLSocket)
}

/**
 * Refuses session tickets with Android's `SSLSockets`: on
 * Conscrypt/BoringSSL `setUseSessionTickets(false)` sets
 * `SSL_OP_NO_TICKET`, which stops TLS 1.2 tickets. TLS 1.3 PSK resumption
 * from the same client's SSLContext session cache may still happen; what
 * isolates credentials is one EstClient (and SSLContext) per credential,
 * closed on renewal. The JVM tests pass a no-op refuser instead
 * (TestFakes), so this is never reached there.
 */
val AndroidSessionTicketRefuser = SessionTicketRefuser { socket ->
    if (android.net.ssl.SSLSockets.isSupportedSocket(socket)) {
        android.net.ssl.SSLSockets.setUseSessionTickets(socket, false)
    }
}

/** Exports the value with Android's `SSLSockets`, available from minSdk 31. */
val AndroidTlsExporter = TlsExporter { socket ->
    if (!android.net.ssl.SSLSockets.isSupportedSocket(socket)) {
        throw IOException("This TLS socket can't export keying material")
    }
    val value = android.net.ssl.SSLSockets.exportKeyingMaterial(
        socket,
        RequestSignature.EXPORTER_LABEL,
        ByteArray(0),
        RequestSignature.EXPORTER_LENGTH,
    ) ?: throw IOException("The TLS socket returned no exported keying material")
    if (value.size != RequestSignature.EXPORTER_LENGTH) {
        throw IOException("The TLS exporter returned ${value.size} bytes, not ${RequestSignature.EXPORTER_LENGTH}")
    }
    value
}

/** The message a request signature covers (the server's docs/protocol.md, "Signing a request"). */
object RequestSignature {
    const val EXPORTER_LABEL = "EXPORTER-eap-enroll-request-signature"
    const val EXPORTER_LENGTH = 32
    private const val LABEL = "eap-enroll request signature v1"
    private const val SHA256_LENGTH = 32

    /**
     * The signed bytes: the label and a zero byte, the exporter, SHA-256 of
     * the client certificate DER (zeros if none was presented), SHA-256 of
     * the body as sent, then the method and path. [path] is the endpoint's
     * full path, e.g. `/.well-known/est/wifi/simpleenroll`.
     */
    fun message(
        exporter: ByteArray,
        clientCertificate: ByteArray?,
        body: ByteArray?,
        method: String,
        path: String,
    ): ByteArray {
        require(exporter.size == EXPORTER_LENGTH) { "The TLS exporter must be $EXPORTER_LENGTH bytes" }
        val certHash = clientCertificate?.let(::sha256) ?: ByteArray(SHA256_LENGTH)
        return LABEL.toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) +
            exporter +
            certHash +
            sha256(body ?: ByteArray(0)) +
            "$method $path".toByteArray(Charsets.US_ASCII)
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}

/**
 * The Wi-Fi network the certificates are for, from `wifi/profile`.
 * [wifiKeyCurves] are the curves the server accepts for Wi-Fi keys, as it
 * names them, strongest first; P-384 for a server that doesn't say.
 */
data class WifiProfile(
    val ssid: String,
    val serverDomain: String,
    val serverCaCertificates: List<X509Certificate>,
    val wifiKeyCurves: List<String> = WifiKeyCurves.DEFAULT,
)

/**
 * EST client for the enrollment server (see the server's docs/protocol.md).
 * Without [credential] only the unauthenticated requests work.
 *
 * Use one client per credential and [close] it when switching to a renewed
 * one. After a new device credential has been stored, presenting the old
 * one makes the server disable the device as if the credential had been
 * copied, so nothing may carry the old certificate:
 *
 * - Each client has its own SSLContext, so its TLS sessions are never
 *   resumed by another client, and [close] makes it refuse further
 *   requests. Connections are TLS 1.3 only. The client also refuses the
 *   session tickets a server may send (`setUseSessionTickets(false)`),
 *   which stops TLS 1.2 tickets; TLS 1.3 PSK resumption from this client's
 *   own session cache may still happen within the client. Isolation
 *   between credentials comes from the per-client SSLContext: one client
 *   per credential, closed when the credential has been replaced.
 * - Every request uses a new connection and asks for `Connection: close`,
 *   so no connection stays open after its answer.
 * - The credential is offered only on the requests that need it, never on
 *   `cacerts` or `device/simpleenroll`: the server checks a client
 *   certificate in the handshake, and an expired one would fail even the
 *   setup with a new code.
 */
class EstClient(
    serverUrl: String,
    private val caFingerprint: String,
    private val credential: ClientCredential? = null,
    private val exporter: TlsExporter = AndroidTlsExporter,
    private val sessionTickets: SessionTicketRefuser = AndroidSessionTicketRefuser,
) : Closeable {
    private val serverUrl = SetupUri.normalizeServerUrl(serverUrl)
    private val anonymous: SSLContext = EstTls.context(caFingerprint, null)
    private val authenticated: SSLContext? = credential?.let { EstTls.context(caFingerprint, it) }
    private val anonymousSockets = EstTls.socketFactory(anonymous, sessionTickets)
    private val authenticatedSockets = authenticated?.let { EstTls.socketFactory(it, sessionTickets) }

    @Volatile
    private var closed = false

    /**
     * Device credential for the Keystore key in [csr], authorized by the
     * one-time [code]. [attestation] is the key's attestation chain (DER,
     * leaf first), generated with SHA-256 of [code] as the challenge.
     */
    fun enrollDevice(
        code: String,
        csr: ByteArray,
        attestation: List<ByteArray>? = null,
        mlDsa: NewMlDsaKey? = null,
    ): List<X509Certificate> =
        certificates(
            post(
                "device/simpleenroll", PKCS10, encodeCsr(csr), bearer = code,
                headers = attestationHeaders(attestation), withCredential = false, newMlDsa = mlDsa,
            ),
        )

    /**
     * New device credential; authenticated with the current one.
     * [attestation] is the new key's attestation chain, generated with
     * SHA-256 of the current credential's certificate as the challenge.
     * [mlDsa] is the new ML-DSA key registered with the credential.
     */
    fun reenrollDevice(
        csr: ByteArray,
        attestation: List<ByteArray>? = null,
        mlDsa: NewMlDsaKey? = null,
    ): List<X509Certificate> =
        certificates(
            post(
                "device/simplereenroll", PKCS10, encodeCsr(csr),
                headers = attestationHeaders(attestation), newMlDsa = mlDsa,
            ),
        )

    /** Wi-Fi certificate for the (new) key in [csr]. */
    fun enrollWifi(csr: ByteArray): List<X509Certificate> =
        certificates(post("wifi/simpleenroll", PKCS10, encodeCsr(csr)))

    /** Tells the server that Wi-Fi works with the certificate [serial], so it revokes older ones. */
    fun confirmWifi(serial: BigInteger) {
        val response = post("wifi/confirm", "text/plain", serial.toString(16).toByteArray())
        if (response.status != HttpURLConnection.HTTP_NO_CONTENT && response.status != HttpURLConnection.HTTP_OK) {
            throw EstException(response.status, "unexpected answer to wifi/confirm")
        }
    }

    /**
     * The Wi-Fi network settings, or null if the server has none (404).
     * Throws [IllegalArgumentException] for a malformed profile.
     */
    fun wifiProfile(): WifiProfile? {
        val response = request("GET", "wifi/profile", null, null, null, allowNotFound = true)
            ?: return null
        if (response.status != HttpURLConnection.HTTP_OK) {
            throw IOException("Unexpected answer to wifi/profile: HTTP ${response.status}")
        }
        val type = response.contentType?.substringBefore(';')?.trim()?.lowercase()
        if (type != "application/json") {
            throw IOException(
                "Unexpected response type ${response.contentType?.let { Untrusted.text(it) }} for wifi/profile",
            )
        }
        return Profiles.parse(response.body)
    }

    fun wifiCaCertificates(): List<X509Certificate> =
        certificates(request("GET", "wifi/cacerts", null, null, null, withCredential = false)!!)

    /**
     * Later requests throw. Its connections aren't pooled, so none is left
     * open. Invalidating the cached TLS sessions is only a precaution:
     * Android's session cache lists no session IDs, so it does nothing
     * there, and the context isn't used again anyway.
     */
    override fun close() {
        closed = true
        listOfNotNull(anonymous, authenticated).forEach { context ->
            val sessions = context.clientSessionContext ?: return@forEach
            sessions.ids.toList().forEach { sessions.getSession(it)?.invalidate() }
        }
    }

    private class Response(val status: Int, val contentType: String?, val body: ByteArray)

    private fun post(
        path: String,
        contentType: String,
        body: ByteArray,
        bearer: String? = null,
        headers: Map<String, String> = emptyMap(),
        withCredential: Boolean = true,
        newMlDsa: NewMlDsaKey? = null,
    ): Response = request(
        "POST", path, contentType, body, bearer,
        headers = headers, withCredential = withCredential, newMlDsa = newMlDsa,
    )!!

    private fun attestationHeaders(chain: List<ByteArray>?): Map<String, String> =
        chain?.let { mapOf("Key-Attestation" to attestationHeader(it)) } ?: emptyMap()

    private fun request(
        method: String,
        path: String,
        contentType: String?,
        body: ByteArray?,
        bearer: String?,
        allowNotFound: Boolean = false,
        headers: Map<String, String> = emptyMap(),
        withCredential: Boolean = true,
        newMlDsa: NewMlDsaKey? = null,
    ): Response? {
        check(!closed) { "This client was closed; its credential may have been replaced" }
        val sockets = if (withCredential) authenticatedSockets ?: anonymousSockets else anonymousSockets
        val signer = if (withCredential) credential?.mlDsa else null
        val signedPath = "/.well-known/est/$path"
        val response = EstHttp(serverUrl, sockets).request(
            method, path, contentType, body, bearer, headers,
        ) { socket ->
            // The exporter only exists now, after the handshake. A request
            // meant to use the credential must have presented its
            // certificate: without local certificates the server never
            // asked for one, so fail here, before any signed or
            // authenticated header is built — also when there is nothing
            // to sign.
            if (withCredential && credential != null && socket.session.localCertificates.isNullOrEmpty()) {
                throw IOException("The server didn't ask for the client certificate")
            }
            if (signer == null && newMlDsa == null) return@request emptyMap()
            val message = RequestSignature.message(
                exporter.export(socket),
                socket.session.localCertificates?.firstOrNull()?.encoded,
                body,
                method,
                signedPath,
            )
            val signed = LinkedHashMap<String, String>()
            signer?.let {
                signed["ML-DSA-Signature"] = Base64.getEncoder().encodeToString(it.sign(message))
            }
            newMlDsa?.let {
                signed["ML-DSA-Key"] = attestationHeader(it.chain)
                signed["ML-DSA-Key-Proof"] = Base64.getEncoder().encodeToString(it.signer.sign(message))
            }
            signed
        }
        if (response.status == HttpURLConnection.HTTP_NOT_FOUND && allowNotFound) {
            return null
        }
        if (response.status !in 200..299) {
            // Only the first line is used; a large error page mustn't hide
            // the status and the headers.
            val text = Untrusted.text(response.body.toString(Charsets.UTF_8).lineSequence().firstOrNull().orEmpty())
            // A zero or negative wait is no instruction; the app then
            // uses its own default.
            val retryAfter = response.header("Retry-After")?.trim()?.toLongOrNull()?.takeIf { it > 0 }
            val reason = response.header("Enroll-Error")?.trim()?.takeIf { reasonPattern.matches(it) }
                ?.let { Untrusted.text(it) }
            val fallback = Untrusted.text(response.reason).ifEmpty { "error" }
            throw EstException(response.status, text.ifEmpty { fallback }, retryAfter, reason)
        }
        val responseBody = if (response.status == HttpURLConnection.HTTP_NO_CONTENT) ByteArray(0) else response.body
        return Response(response.status, response.contentType, responseBody)
    }

    private fun certificates(response: Response): List<X509Certificate> {
        val type = response.contentType?.substringBefore(';')?.trim()?.lowercase()
        if (type != "application/pkcs7-mime") {
            throw IOException("Unexpected response type ${response.contentType?.let { Untrusted.text(it) }}")
        }
        return Pkcs7.fromEstBody(response.body)
    }


    private fun encodeCsr(der: ByteArray): ByteArray = Base64.getEncoder().encode(der)

    companion object {
        private const val PKCS10 = "application/pkcs10"
        private val reasonPattern = Regex("[a-z0-9_]{1,64}")

        /** The `Key-Attestation` header: standard base64, one line, of the concatenated DER certificates. */
        fun attestationHeader(chain: List<ByteArray>): String {
            require(chain.isNotEmpty()) { "Empty attestation chain" }
            val all = ByteArrayOutputStream()
            chain.forEach { all.write(it) }
            return Base64.getEncoder().encodeToString(all.toByteArray())
        }
    }
}
