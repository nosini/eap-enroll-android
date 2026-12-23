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

/** Signs a version 2 message ([SignedMessage]) with an SLH-DSA key. */
fun interface SlhDsaSigner {
    fun sign(message: ByteArray): ByteArray
}

/** A new SLH-DSA key registered with a device credential: its public key and its signer. */
class NewSlhDsaKey(val publicKey: ByteArray, val signer: SlhDsaSigner)

/**
 * The server didn't prove itself with an SLH-DSA key this phone has pinned.
 * Whatever it answered came from an unknown server and means nothing for the
 * enrollment, and nothing but the request for the proof was sent.
 */
class ServerProofException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** Exports the TLS keying material that binds a signature to its connection. */
fun interface TlsExporter {
    /** The exporter value of [length] bytes for [label] and an empty context, once the handshake is done. */
    fun export(socket: SSLSocket, label: String, length: Int): ByteArray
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
val AndroidTlsExporter = TlsExporter { socket, label, length ->
    if (!android.net.ssl.SSLSockets.isSupportedSocket(socket)) {
        throw IOException("This TLS socket can't export keying material")
    }
    val value = android.net.ssl.SSLSockets.exportKeyingMaterial(socket, label, ByteArray(0), length)
        ?: throw IOException("The TLS socket returned no exported keying material")
    if (value.size != length) {
        throw IOException("The TLS exporter returned ${value.size} bytes, not $length")
    }
    value
}

/**
 * The version 1 message, for credentials and requests without an SLH-DSA key
 * (the server's docs/protocol.md, "Signing a request"). [SignedMessage] is
 * version 2.
 */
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
 * - Every request uses a new connection, closed after its answer.
 * - With [serverKeys], the server first has to prove itself on every
 *   connection, with one of these SLH-DSA keys. Only then is the request
 *   sent, on the same connection; until then every failure is a
 *   [ServerProofException] or another [IOException], never an
 *   [EstException].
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
    serverKeys: List<String> = emptyList(),
    private val log: (String) -> Unit = {},
) : Closeable {
    /**
     * The SHA-256 fingerprints (hex) of the server's SLH-DSA keys. Empty: the
     * TLS certificate alone proves the server. [wifiProfile] updates them.
     */
    var serverKeys: List<String> = serverKeys
        private set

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
        slhDsa: NewSlhDsaKey? = null,
    ): List<X509Certificate> =
        certificates(
            post(
                "device/simpleenroll", PKCS10, encodeCsr(csr), bearer = code,
                withCredential = false, newKeys = NewKeys(attestation, mlDsa, slhDsa),
            ),
        )

    /**
     * New device credential; authenticated with the current one.
     * [attestation] is the new key's attestation chain, generated with
     * SHA-256 of the current credential's certificate as the challenge.
     * [mlDsa] and [slhDsa] are the new keys registered with the credential.
     */
    fun reenrollDevice(
        csr: ByteArray,
        attestation: List<ByteArray>? = null,
        mlDsa: NewMlDsaKey? = null,
        slhDsa: NewSlhDsaKey? = null,
    ): List<X509Certificate> =
        certificates(
            post(
                "device/simplereenroll", PKCS10, encodeCsr(csr),
                newKeys = NewKeys(attestation, mlDsa, slhDsa),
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
     *
     * The answer also lists the server's SLH-DSA keys, which replace
     * [serverKeys] if the server proved this connection with one of them.
     */
    fun wifiProfile(): WifiProfile? {
        val response = request("GET", "wifi/profile", null, null, null, allowNotFound = true)
            ?: return null
        if (response.status != HttpURLConnection.HTTP_OK) {
            throw IOException("Unexpected answer to wifi/profile: HTTP ${response.status}")
        }
        if (!isJson(response.contentType)) {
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

    /** What an enrollment or renewal registers besides its CSR's key. */
    private class NewKeys(attestation: List<ByteArray>?, val mlDsa: NewMlDsaKey?, val slhDsa: NewSlhDsaKey?) {
        val attestation: ByteArray? = attestation?.let(::concatenate)
        val mlDsaChain: ByteArray? = mlDsa?.let { concatenate(it.chain) }
    }

    private fun post(
        path: String,
        contentType: String,
        body: ByteArray,
        bearer: String? = null,
        withCredential: Boolean = true,
        newKeys: NewKeys? = null,
    ): Response = request(
        "POST", path, contentType, body, bearer, withCredential = withCredential, newKeys = newKeys,
    )!!

    private fun request(
        method: String,
        path: String,
        contentType: String?,
        body: ByteArray?,
        bearer: String?,
        allowNotFound: Boolean = false,
        withCredential: Boolean = true,
        newKeys: NewKeys? = null,
    ): Response? {
        check(!closed) { "This client was closed; its credential may have been replaced" }
        val sockets = if (withCredential) authenticatedSockets ?: anonymousSockets else anonymousSockets
        val signedBy = if (withCredential) credential else null
        val listsServerKeys = signedBy != null && path == "wifi/profile"
        val response = EstHttp(serverUrl, sockets).connect { connection ->
            val provenBy = if (serverKeys.isEmpty()) null else prove(connection, serverKeys, last = false)
            if (!connection.reusable) {
                throw ServerProofException("The server closed the connection after proving itself")
            }
            // A request meant to use the credential must have presented its
            // certificate: without local certificates the server never
            // asked for one, so fail here, before any signed or
            // authenticated header is built — also when there is nothing
            // to sign.
            if (signedBy != null && connection.socket.session.localCertificates.isNullOrEmpty()) {
                throw IOException("The server didn't ask for the client certificate")
            }
            val headers = signedHeaders(connection.socket, signedBy, newKeys, body, method, EST + path)
            // The first keys are checked on this connection, after the answer.
            val checksKeys = listsServerKeys && provenBy == null
            connection.request(method, path, contentType, body, bearer, headers, last = !checksKeys).also {
                if (listsServerKeys && it.status == HttpURLConnection.HTTP_OK) {
                    updateServerKeys(connection, provenBy, it)
                }
            }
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
            val reason = reason(response)
            val fallback = Untrusted.text(response.reason).ifEmpty { "error" }
            throw EstException(response.status, text.ifEmpty { fallback }, retryAfter, reason)
        }
        val responseBody = if (response.status == HttpURLConnection.HTTP_NO_CONTENT) ByteArray(0) else response.body
        return Response(response.status, response.contentType, responseBody)
    }

    /**
     * Has the server sign this connection with one of [accepted], and
     * returns that key's fingerprint. The signature covers a value exported
     * from the connection and the certificate the server presented in it, so
     * neither a copied proof nor a forged certificate passes.
     */
    private fun prove(connection: EstHttp.Connection, accepted: List<String>, last: Boolean): String {
        val response = try {
            connection.request("POST", PROOF, null, null, null, last = last)
        } catch (e: IOException) {
            throw ServerProofException("The server didn't answer the request to prove itself: ${e.message}", e)
        }
        if (response.status != HttpURLConnection.HTTP_OK) {
            val reason = reason(response)?.let { " ($it)" }.orEmpty()
            throw ServerProofException("The server didn't prove itself: HTTP ${response.status}$reason")
        }
        if (response.body.size != SlhDsa.PUBLIC_KEY_LENGTH + SlhDsa.SIGNATURE_LENGTH) {
            throw ServerProofException("The server's proof has ${response.body.size} bytes")
        }
        val publicKey = response.body.copyOf(SlhDsa.PUBLIC_KEY_LENGTH)
        val fingerprint = Hex.encode(MessageDigest.getInstance("SHA-256").digest(publicKey))
        if (fingerprint !in accepted) {
            throw ServerProofException("The server proved itself with an unknown key ($fingerprint)")
        }
        val purpose = SignedMessage.Purpose.SERVER
        val message = SignedMessage.build(
            purpose,
            exporter.export(connection.socket, purpose.exporterLabel, SignedMessage.EXPORTER_LENGTH),
            connection.socket.session.peerCertificates[0].encoded,
            newKeys = null, body = null, method = "POST", path = EST + PROOF,
        )
        val signature = response.body.copyOfRange(SlhDsa.PUBLIC_KEY_LENGTH, response.body.size)
        if (!SlhDsa.verify(publicKey, message, signature)) {
            throw ServerProofException("The server's proof isn't valid for this connection")
        }
        return fingerprint
    }

    /**
     * Takes over the server's keys from the profile in [answer]. [provenBy] is
     * the key that proved this connection. Without one (no key known yet),
     * the server has to prove the connection now with a key from the list.
     * That way a wrong list can't lock the phone out. Never fails: a usable
     * profile is usable either way, and [wifiProfile] refuses another one,
     * whose keys don't count.
     */
    private fun updateServerKeys(connection: EstHttp.Connection, provenBy: String?, answer: EstHttp.Response) {
        if (!isJson(answer.contentType)) return
        try {
            Profiles.parse(answer.body)
        } catch (e: IllegalArgumentException) {
            return
        }
        val listed = Profiles.serverKeys(answer.body) ?: return
        if (provenBy != null) {
            if (provenBy !in listed) {
                log("The server's key list doesn't have the key it uses; keeping the known keys")
            } else if (listed != serverKeys) {
                serverKeys = listed
                log("The server's SLH-DSA keys changed: ${listed.joinToString()}")
            }
            return
        }
        try {
            prove(connection, listed, last = true)
        } catch (e: IOException) {
            log("Not requiring server proofs yet: ${Errors.describe(e)}")
            return
        }
        serverKeys = listed
        log("The server proved itself; from now on every connection needs that. Its keys: ${listed.joinToString()}")
    }

    /**
     * The signatures and new keys of a request, made after the handshake: they
     * cover values exported from the connection. Which message a key signs
     * depends on whether its credential has (or gets) an SLH-DSA key.
     */
    private fun signedHeaders(
        socket: SSLSocket,
        signedBy: ClientCredential?,
        newKeys: NewKeys?,
        body: ByteArray?,
        method: String,
        path: String,
    ): Map<String, String> {
        val certificate = socket.session.localCertificates?.firstOrNull()?.encoded
        val version1 by lazy {
            RequestSignature.message(
                exporter.export(socket, RequestSignature.EXPORTER_LABEL, RequestSignature.EXPORTER_LENGTH),
                certificate, body, method, path,
            )
        }
        val newKeysHash = newKeys?.let {
            SignedMessage.newKeysHash(it.attestation, it.mlDsaChain, it.slhDsa?.publicKey)
        }
        fun version2(purpose: SignedMessage.Purpose) = SignedMessage.build(
            purpose,
            exporter.export(socket, purpose.exporterLabel, SignedMessage.EXPORTER_LENGTH),
            certificate, newKeysHash, body, method, path,
        )

        val headers = LinkedHashMap<String, String>()
        fun header(name: String, value: ByteArray) {
            headers[name] = Base64.getEncoder().encodeToString(value)
        }
        if (signedBy?.slhDsa != null) {
            val message = version2(SignedMessage.Purpose.REQUEST)
            signedBy.mlDsa?.let { header("ML-DSA-Signature", it.sign(message)) }
            header("SLH-DSA-Signature", signedBy.slhDsa.sign(message))
        } else {
            signedBy?.mlDsa?.let { header("ML-DSA-Signature", it.sign(version1)) }
        }
        if (newKeys == null) return headers
        newKeys.attestation?.let { header("Key-Attestation", it) }
        val proven = if (newKeys.slhDsa != null) version2(SignedMessage.Purpose.NEW_KEY) else null
        newKeys.mlDsa?.let {
            header("ML-DSA-Key", newKeys.mlDsaChain!!)
            header("ML-DSA-Key-Proof", it.signer.sign(proven ?: version1))
        }
        newKeys.slhDsa?.let {
            header("SLH-DSA-Key", it.publicKey)
            header("SLH-DSA-Key-Proof", it.signer.sign(proven!!))
        }
        return headers
    }

    /** The server's machine-readable reason for an error, if it has a well-formed one. */
    private fun reason(response: EstHttp.Response): String? =
        response.header("Enroll-Error")?.trim()?.takeIf { reasonPattern.matches(it) }?.let { Untrusted.text(it) }

    private fun isJson(contentType: String?): Boolean =
        contentType?.substringBefore(';')?.trim()?.lowercase() == "application/json"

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

        private const val EST = "/.well-known/est/"
        private const val PROOF = "server/proof"

        /** The `Key-Attestation` header: standard base64, one line, of the concatenated DER certificates. */
        fun attestationHeader(chain: List<ByteArray>): String =
            Base64.getEncoder().encodeToString(concatenate(chain))

        private fun concatenate(chain: List<ByteArray>): ByteArray {
            require(chain.isNotEmpty()) { "Empty attestation chain" }
            val all = ByteArrayOutputStream()
            chain.forEach { all.write(it) }
            return all.toByteArray()
        }
    }
}
