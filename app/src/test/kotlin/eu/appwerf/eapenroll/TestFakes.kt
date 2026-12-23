package eu.appwerf.eapenroll

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsExchange
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Collections
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Device keys in memory. Keys made with a challenge get a stand-in
 * attestation chain (a certificate for the key, then a fake root); servers
 * that don't require attestation ignore it. Without [attest], keys have no
 * attestation, like the Keystore's fallback when attesting fails.
 */
class MemoryKeys : DeviceKeys {
    val keys = HashMap<String, KeyPair>()
    val challenges = ArrayList<ByteArray?>()

    /** Every key made, in order, including deleted ones. */
    val created = ArrayList<KeyPair>()
    private val attestations = HashMap<String, List<ByteArray>>()
    private val attestationRoot = TestPki.root("Fake Attestation Root")
    private var next = 0

    /** Thrown by [create] instead of making a key, like a Keystore that fails. */
    var createFailure: Exception? = null

    var attest = true

    override fun create(challenge: ByteArray?): String {
        createFailure?.let { throw it }
        val alias = "device-${next++}"
        val keyPair = TestPki.keyPair("secp256r1")
        keys[alias] = keyPair
        created += keyPair
        challenges += challenge
        if (challenge != null && attest) {
            attestations[alias] = listOf(
                TestPki.leaf(attestationRoot, "Android Keystore Key", keyPair).encoded,
                attestationRoot.cert.encoded,
            )
        }
        return alias
    }

    override fun keyPair(alias: String) = keys[alias] ?: throw MissingDeviceKeyException(alias)

    override fun attestation(alias: String): List<ByteArray>? = attestations[alias]

    override fun delete(alias: String) {
        keys.remove(alias)
        attestations.remove(alias)
    }

    override fun deleteOthers(keep: Set<String>) {
        (keys.keys - keep).forEach(::delete)
    }
}

/**
 * ML-DSA keys in memory. The "public key" in the chain is the key's secret,
 * so a test server can check a proof; signatures are a deterministic 4627
 * bytes derived from that secret and SHA-512 of the message.
 */
class MemoryMlDsaKeys : MlDsaKeys {
    private class Key(val secret: ByteArray)

    private val keys = LinkedHashMap<String, Key>()

    /** Every challenge passed to [create], in order. */
    val challenges = ArrayList<ByteArray>()

    /** Every alias made, in order, including deleted ones. */
    val created = ArrayList<String>()

    /** Every alias passed to [delete], whether it existed or not. */
    val deleted = ArrayList<String>()

    /** Thrown by [create] instead of making a key, like a Keystore that fails. */
    var createFailure: Exception? = null

    /** Whether [chain] looks attested (a second certificate); it changes no signature. */
    var attest = true

    private var next = 0

    override fun create(challenge: ByteArray): String {
        createFailure?.let { throw it }
        val alias = "mldsa-${next++}"
        keys[alias] = Key(ByteArray(64).also(SecureRandom()::nextBytes))
        challenges += challenge.copyOf()
        created += alias
        return alias
    }

    override fun chain(alias: String): List<ByteArray> {
        val key = keys[alias] ?: throw MissingDeviceKeyException(alias)
        return listOf(key.secret.copyOf()) + if (attest) listOf(ATTESTATION_ROOT) else emptyList()
    }

    override fun sign(alias: String, message: ByteArray): ByteArray {
        val key = keys[alias] ?: throw MissingDeviceKeyException(alias)
        return signature(key.secret, message)
    }

    override fun delete(alias: String) {
        deleted += alias
        keys.remove(alias)
    }

    override fun deleteOthers(keep: Set<String>) {
        (keys.keys - keep).forEach(::delete)
    }

    /** The secret a test server needs to check this key's signatures. */
    fun secret(alias: String): ByteArray? = keys[alias]?.secret

    fun exists(alias: String): Boolean = alias in keys

    companion object {
        private val ATTESTATION_ROOT = "fake-mldsa-attestation-root".toByteArray()

        fun signature(secret: ByteArray, message: ByteArray): ByteArray {
            val digest = MessageDigest.getInstance("SHA-512").digest(secret + message)
            return ByteArray(4627) { digest[it % digest.size] }
        }
    }
}

/** AES-GCM keys in memory in place of the Keystore's. */
class MemoryWrappingKeys : WrappingKeys {
    val keys = LinkedHashMap<String, SecretKey>()

    /** Thrown by [create], like a Keystore that fails. */
    var createFailure: Exception? = null

    override fun create(alias: String) {
        createFailure?.let { throw it }
        keys[alias] = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }

    override fun exists(alias: String) = alias in keys

    override fun encrypt(alias: String, plaintext: ByteArray): WrappingKeys.Encrypted {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keys[alias])
        return WrappingKeys.Encrypted(cipher.iv, cipher.doFinal(plaintext))
    }

    override fun decrypt(alias: String, encrypted: WrappingKeys.Encrypted): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keys[alias], GCMParameterSpec(128, encrypted.iv))
        return cipher.doFinal(encrypted.ciphertext)
    }

    override fun delete(alias: String) {
        keys.remove(alias)
    }

    override fun aliases() = keys.keys.toList()
}

/** Stores JSON, so every step also goes through the state serialisation. */
class MemoryStore : StateStore {
    var json: String? = null

    override fun load() = json?.let(EnrollmentState::parse)

    override fun save(state: EnrollmentState?) {
        json = state?.toJson()?.toString()
    }
}

/**
 * Wi-Fi keys in the KeyChain, in memory. [available] stands for both
 * delegated scopes; the failures make a step throw like the platform does.
 */
class FakeWifiKeys : WifiKeys {
    var available = true

    /** What [canDelete] answers; null follows [available]. */
    var deletable: Boolean? = null
    val keys = HashMap<String, KeyPair>()
    val chains = HashMap<String, List<X509Certificate>>()
    val granted = HashSet<String>()

    /** Every key made, in order, including deleted ones. */
    val created = ArrayList<KeyPair>()

    /** Every alias [delete] was called with, whether it existed or not. */
    val deleted = ArrayList<String>()

    /** The curve of every [create] call, in order, including failed ones. */
    val curves = ArrayList<String>()

    /** Curves [create] refuses, as a phone's KeyChain that can't make them would. */
    var refusedCurves = emptySet<String>()

    var availableFailure: Exception? = null
    var createFailure: Exception? = null
    var storeFailure: Exception? = null
    var grantFailure: Exception? = null

    /** Returns an exception to throw for an alias, or null to let the deletion through. */
    var deleteFailure: ((String) -> Exception?)? = null

    override fun available(): Boolean {
        availableFailure?.let { throw it }
        return available
    }

    override fun canDelete(): Boolean {
        availableFailure?.let { throw it }
        return deletable ?: available
    }

    override fun create(alias: String, curve: String): KeyPair {
        curves += curve
        createFailure?.let { throw it }
        if (curve in refusedCurves) throw IllegalStateException("The KeyChain can't make $curve keys")
        val keyPair = TestPki.keyPair(curve)
        keys[alias] = keyPair
        created += keyPair
        return keyPair
    }

    override fun store(alias: String, chain: List<X509Certificate>) {
        storeFailure?.let { throw it }
        chains[alias] = chain
        grantFailure?.let { throw it }
        granted += alias
    }

    override fun delete(alias: String) {
        deleteFailure?.invoke(alias)?.let { throw it }
        deleted += alias
        keys.remove(alias)
        chains.remove(alias)
        granted.remove(alias)
    }
}

class Install(val profile: WifiProfile, val wpa3: Boolean, val identity: String, val key: WifiKey, val chain: List<X509Certificate>)

class RecordingWifi : WifiInstaller {
    val installs = ArrayList<Install>()

    /** Thrown by [install], like a suggestion Wi-Fi refuses. */
    var installFailure: Exception? = null

    /** Thrown by [checkAllowed], like Wi-Fi control turned off. */
    var notAllowed: WifiInstallException? = null

    /** What [isInstalled] answers; set to false to simulate Android removing the suggestion. */
    var installed = true

    /** What [supportsTls13] answers; false is a phone below Android 14 or without Wi-Fi TLS 1.3. */
    var tls13 = true

    override fun supportsTls13() = tls13

    override fun install(profile: WifiProfile, wpa3: Boolean, identity: String, key: WifiKey, chain: List<X509Certificate>) {
        installFailure?.let { throw it }
        installs += Install(profile, wpa3, identity, key, chain)
        installed = true
    }

    override fun checkAllowed() {
        notAllowed?.let { throw it }
    }

    override fun isInstalled(profile: WifiProfile): Boolean = installed
}

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

/**
 * A no-op session ticket refuser for the JVM tests: their sockets are not
 * Android `SSLSockets` (and the stub android.jar would throw "not mocked"
 * if asked), and they open no session a later credential could resume.
 */
val NoSessionTicketRefuser = SessionTicketRefuser { }

/**
 * A local HTTPS server that answers every request with [answer], for
 * testing how the client handles the server's error answers. Its
 * certificate is for [hostName], issued by [ca]; [caFingerprint] goes where
 * the setup link's fingerprint would. It speaks TLS 1.3 only, like the real
 * server. Like the real server, it asks for a client certificate without
 * requiring one, and a client certificate it gets must be valid and issued
 * by [deviceCa], or the handshake fails. It records every one it gets.
 */
class FakeEstServer(hostName: String = "localhost") : AutoCloseable {
    class Request(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val clientCertificate: X509Certificate?,
        val body: ByteArray,
        /** The client's port: the same for requests on one connection. */
        val clientPort: Int,
    )
    class Answer(val status: Int, val body: ByteArray, val headers: Map<String, String> = emptyMap()) {
        constructor(status: Int, body: String = "", headers: Map<String, String> = emptyMap()) :
            this(status, body.toByteArray(), headers)
    }

    companion object {
        /** A certificate from [issuer] for the key in the request's CSR, as the server sends it. */
        fun issue(
            request: Request,
            issuer: TestPki.Issuer,
            name: String,
            notBefore: Date = Date(System.currentTimeMillis() - 3_600_000),
            notAfter: Date = Date(System.currentTimeMillis() + 86_400_000),
            /** Certificates after the issuer's, e.g. its CA. */
            moreChain: List<X509Certificate> = emptyList(),
        ): Answer {
            val leaf = TestPki.leaf(issuer, name, KeyPair(csrKey(request), null), notBefore, notAfter)
            return certificates(listOf(leaf, issuer.cert) + moreChain)
        }

        /** The public key in the request's CSR. */
        fun csrKey(request: Request): PublicKey {
            val csr = Base64.getMimeDecoder().decode(request.body)
            val info = Der.parse(csr).children()[0]
            return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(info.children()[2].encoded()))
        }

        /** [chain] as a certs-only answer. */
        fun certificates(chain: List<X509Certificate>) = Answer(
            200,
            Base64.getEncoder().encodeToString(TestPki.certsOnly(chain)),
            mapOf("Content-Type" to "application/pkcs7-mime; smime-type=certs-only"),
        )

        /** The answer to `wifi/profile`. */
        fun profile(profile: WifiProfile) =
            Answer(200, Profiles.toJson(profile).toString(), mapOf("Content-Type" to "application/json"))
    }

    private val root = TestPki.root("Fake EST Root")
    private val ca = TestPki.intermediate(root, "Fake EST CA")
    val caFingerprint: String = Hex.encode(sha256(ca.cert.encoded))

    /** The CA whose client certificates the server accepts: device credentials come from it. */
    val deviceCa: TestPki.Issuer = TestPki.root("Fake Device CA")

    /** The certificate the server presents. */
    lateinit var serverCertificate: X509Certificate
        private set
    val requests: MutableList<Request> = Collections.synchronizedList(ArrayList())

    /** Client certificates received in handshakes, whether or not a request followed. */
    val handshakeClientCertificates: MutableList<X509Certificate> = Collections.synchronizedList(ArrayList())

    @Volatile
    var answer: (Request) -> Answer = { Answer(500, "no answer configured") }

    /** The exporter value the client should use, when tests set [mlDsaKeys]. */
    @Volatile
    var exporter: ByteArray = ByteArray(32) { 0x42 }

    /** When set, checks ML-DSA headers; the problems are collected in [mlDsaProblems]. */
    @Volatile
    var mlDsaKeys: MemoryMlDsaKeys? = null

    /** The secret of the credential a request is signed with, or null when it has no ML-DSA key. */
    @Volatile
    var mlDsaSecret: ((Request) -> ByteArray?)? = null

    val mlDsaProblems: MutableList<String> = Collections.synchronizedList(ArrayList())

    private val server: HttpsServer = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
        val keys = TestPki.keyPair()
        val leaf = TestPki.leaf(ca, hostName, keys, serverAuth = true)
        serverCertificate = leaf
        val password = CharArray(0)
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null)
            setKeyEntry("server", keys.private, password, arrayOf(leaf, ca.cert))
        }
        val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(store, password) }.keyManagers
        val context = SSLContext.getInstance("TLS").apply {
            init(keyManagers, arrayOf(DeviceClients(deviceCa, handshakeClientCertificates)), null)
        }
        httpsConfigurator = object : HttpsConfigurator(context) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(context.defaultSSLParameters.apply {
                    wantClientAuth = true
                    protocols = arrayOf("TLSv1.3")
                })
            }
        }
        createContext("/") { exchange ->
            val request = Request(
                exchange.requestMethod,
                exchange.requestURI.path.removePrefix("/.well-known/est/"),
                exchange.requestHeaders.mapKeys { it.key.lowercase() }.mapValues { it.value.first() },
                runCatching { (exchange as HttpsExchange).sslSession.peerCertificates[0] as X509Certificate }.getOrNull(),
                exchange.requestBody.readBytes(),
                exchange.remoteAddress.port,
            )
            requests += request
            verifyMlDsa(request)
            val reply = answer(request)
            reply.headers.forEach { (name, value) -> exchange.responseHeaders.add(name, value) }
            if (!exchange.responseHeaders.containsKey("Content-Type")) {
                exchange.responseHeaders.add("Content-Type", "text/plain; charset=utf-8")
            }
            val body = reply.body
            exchange.sendResponseHeaders(reply.status, if (body.isEmpty()) -1 else body.size.toLong())
            if (body.isNotEmpty()) exchange.responseBody.use { it.write(body) }
            exchange.close()
        }
        start()
    }

    val url: String = "https://localhost:${server.address.port}"

    /**
     * Checks the ML-DSA headers as the real server does, with [exporter] and
     * the client certificate from the handshake. The credential's secret
     * comes from [mlDsaSecret]; a new key's proof is checked against the
     * secret in its chain.
     */
    private fun verifyMlDsa(request: Request) {
        if (mlDsaKeys == null) return
        val message = RequestSignature.message(
            exporter,
            request.clientCertificate?.encoded,
            request.body,
            request.method,
            "/.well-known/est/${request.path}",
        )
        val keyHeader = request.headers["ml-dsa-key"]
        if (keyHeader != null) {
            try {
                val chain = Base64.getDecoder().decode(keyHeader)
                if (chain.size < 64) {
                    mlDsaProblems += "ML-DSA-Key is too short"
                } else {
                    val secret = chain.copyOfRange(0, 64)
                    val proof = request.headers["ml-dsa-key-proof"]
                    if (proof == null) {
                        mlDsaProblems += "ML-DSA-Key without a proof"
                    } else {
                        val expected = MemoryMlDsaKeys.signature(secret, message)
                        if (!MessageDigest.isEqual(expected, Base64.getDecoder().decode(proof))) {
                            mlDsaProblems += "ML-DSA-Key-Proof does not verify"
                        }
                    }
                }
            } catch (e: Exception) {
                mlDsaProblems += "ML-DSA-Key headers: ${e.message}"
            }
        } else if (request.headers["ml-dsa-key-proof"] != null) {
            mlDsaProblems += "ML-DSA-Key-Proof without a key"
        }

        val secret = mlDsaSecret?.invoke(request)
        val signature = request.headers["ml-dsa-signature"]
        when {
            secret != null && signature == null -> mlDsaProblems += "${request.path} has no ML-DSA-Signature"
            secret == null && signature != null -> mlDsaProblems += "${request.path} has an unexpected ML-DSA-Signature"
            secret != null && signature != null -> {
                val expected = MemoryMlDsaKeys.signature(secret, message)
                if (!MessageDigest.isEqual(expected, Base64.getDecoder().decode(signature))) {
                    mlDsaProblems += "${request.path} has a wrong ML-DSA-Signature"
                }
            }
        }
    }

    /** Records client certificates, then checks them against [ca] (validity, chain, client auth). */
    private class DeviceClients(ca: TestPki.Issuer, private val seen: MutableList<X509Certificate>) : X509TrustManager {
        private val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(KeyStore.getInstance("PKCS12").apply {
                load(null)
                setCertificateEntry("device-ca", ca.cert)
            })
        }.trustManagers.single() as X509TrustManager

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            chain?.firstOrNull()?.let { seen += it }
            trust.checkClientTrusted(chain, authType)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) =
            throw CertificateException("not a client")

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    override fun close() = server.stop(0)
}
