package eu.appwerf.eapenroll

import java.io.File
import java.security.GeneralSecurityException
import java.util.Base64
import java.util.Date
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The server proof, the pinned server keys and SLH-DSA request signatures,
 * with real SLH-DSA on both ends. The fake server checks every request like
 * the real one: which message is signed, by which key, over what.
 */
class ServerProofTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val server = FakeEstServer()
    private val keys = MemoryKeys()
    private val mlDsa = MemoryMlDsaKeys()
    private val wrapping = MemoryWrappingKeys()
    private val store = MemoryStore()
    private val wifi = RecordingWifi()
    private val logs = ArrayList<String>()
    private var now = System.currentTimeMillis()
    private var build = "build-1"
    private val hour = 3_600_000L

    /** How long a new device credential is valid. */
    private var deviceLife = 300 * 86_400_000L
    private val day = 86_400_000L
    private val code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** Stands for the TLS exporter: the same on both ends, different for each label. */
    private val exporter = TlsExporter { _, label, length ->
        val seed = sha256(label.toByteArray())
        ByteArray(length) { seed[it % seed.size] }
    }
    private lateinit var slhDsa: WrappedSlhDsaKeys
    private lateinit var enroller: Enroller
    private val wifiCa = TestPki.root("Wi-Fi CA")
    private val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))

    private var serverKey = ACTIVE
    private var listed: List<String>? = listOf(fingerprint(ACTIVE), fingerprint(STANDBY))

    /** The answer to `server/proof`; null for a correct proof. */
    private var proofAnswer: (() -> FakeEstServer.Answer)? = null

    /** Answers a request (other than the proof) instead of the normal answer, if not null. */
    private var refuse: ((FakeEstServer.Request) -> FakeEstServer.Answer?) = { null }

    /** SLH-DSA public keys by the credential they were registered with. */
    private val registered = HashMap<ByteKey, ByteArray>()
    private val problems = ArrayList<String>()

    private data class ByteKey(val hex: String)

    @Before
    fun start() {
        slhDsa = WrappedSlhDsaKeys(folder.root, wrapping)
        enroller = Enroller(
            keys, wifi, store, log = { logs += it }, clock = { now }, mlDsaKeys = mlDsa, slhDsaKeys = slhDsa,
            osBuild = { build }, exporter = exporter, sessionTickets = NoSessionTicketRefuser,
        )
        server.answer = { request ->
            if (request.path == "server/proof") {
                proofAnswer?.invoke() ?: proof()
            } else {
                refuse(request) ?: normal(request)
            }
        }
    }

    @After
    fun stop() = server.close()

    private fun link(pin: String? = fingerprint(ACTIVE)) = SetupUri.parse(
        "eapenroll://setup?v=1&url=${server.url}&ca=${server.caFingerprint}&code=$code" +
            pin?.let { "&slh=$it" }.orEmpty(),
    )

    private fun proof(
        key: SlhDsa.KeyPair = serverKey,
        certificate: ByteArray = server.serverCertificate.encoded,
    ): FakeEstServer.Answer {
        val purpose = SignedMessage.Purpose.SERVER
        val message = SignedMessage.build(
            purpose, ByteArray(64) { sha256(purpose.exporterLabel.toByteArray())[it % 32] }, certificate, null, null,
            "POST", "/.well-known/est/server/proof",
        )
        return FakeEstServer.Answer(
            200, key.publicKey + SlhDsa.sign(key.privateKey, message),
            mapOf("Content-Type" to "application/octet-stream"),
        )
    }

    private fun normal(request: FakeEstServer.Request): FakeEstServer.Answer {
        verify(request)
        return when (request.path) {
            "device/simpleenroll", "device/simplereenroll" -> {
                val leaf = TestPki.leaf(
                    server.deviceCa, "alice", java.security.KeyPair(FakeEstServer.csrKey(request), null),
                    // The fake server's TLS checks it against the real time.
                    Date(System.currentTimeMillis() - 3_600_000), Date(now + deviceLife),
                )
                request.headers["slh-dsa-key"]?.let {
                    registered[ByteKey(Hex.encode(leaf.encoded))] = Base64.getDecoder().decode(it)
                }
                FakeEstServer.certificates(listOf(leaf, server.deviceCa.cert))
            }
            "wifi/profile" -> {
                val json = Profiles.toJson(profile)
                listed?.let { json.put("server_slh_dsa_keys", org.json.JSONArray(it)) }
                FakeEstServer.Answer(200, json.toString(), mapOf("Content-Type" to "application/json"))
            }
            "wifi/simpleenroll" ->
                FakeEstServer.issue(request, wifiCa, "alice", Date(now - day), Date(now + 400 * day))
            "wifi/confirm" -> FakeEstServer.Answer(204)
            else -> FakeEstServer.Answer(503, "unavailable\n")
        }
    }

    /** Checks the request's signatures as the server's protocol says. */
    private fun verify(request: FakeEstServer.Request) {
        fun header(name: String) = request.headers[name]?.let { Base64.getDecoder().decode(it) }
        val path = "/.well-known/est/${request.path}"
        val certificate = request.clientCertificate?.encoded
        val newKeys = SignedMessage.newKeysHash(header("key-attestation"), header("ml-dsa-key"), header("slh-dsa-key"))
        fun version2(purpose: SignedMessage.Purpose) = SignedMessage.build(
            purpose, ByteArray(64) { sha256(purpose.exporterLabel.toByteArray())[it % 32] }, certificate, newKeys,
            request.body, request.method, path,
        )
        val version1 = RequestSignature.message(
            sha256(RequestSignature.EXPORTER_LABEL.toByteArray()), certificate, request.body, request.method, path,
        )
        val current = certificate?.let { registered[ByteKey(Hex.encode(it))] }
        val signature = header("slh-dsa-signature")
        if (current == null && signature != null) problems += "$path: unexpected SLH-DSA-Signature"
        if (current != null &&
            (signature == null || !SlhDsa.verify(current, version2(SignedMessage.Purpose.REQUEST), signature))
        ) {
            problems += "$path: SLH-DSA-Signature missing or wrong"
        }
        val state = store.load()
        val mlDsaAlias = state?.takeIf { it.deviceChain[0].encoded.contentEquals(certificate) }?.mlDsaAlias
        if (mlDsaAlias != null) {
            val message = if (current != null) version2(SignedMessage.Purpose.REQUEST) else version1
            val expected = MemoryMlDsaKeys.signature(mlDsa.secret(mlDsaAlias)!!, message)
            if (!expected.contentEquals(header("ml-dsa-signature"))) problems += "$path: wrong ML-DSA-Signature"
        }
        val newKey = header("slh-dsa-key")
        val proof = header("slh-dsa-key-proof")
        if (newKey != null && (proof == null || !SlhDsa.verify(newKey, version2(SignedMessage.Purpose.NEW_KEY), proof))) {
            problems += "$path: SLH-DSA-Key-Proof missing or wrong"
        }
        header("ml-dsa-key")?.let {
            val message = if (newKey != null) version2(SignedMessage.Purpose.NEW_KEY) else version1
            val expected = MemoryMlDsaKeys.signature(it.copyOf(64), message)
            if (!expected.contentEquals(header("ml-dsa-key-proof"))) problems += "$path: wrong ML-DSA-Key-Proof"
        }
    }

    private fun noProblems() = assertEquals(emptyList<String>(), problems)

    /** Every request came after a proof on its own connection. */
    private fun everyConnectionWasProven() {
        for ((_, requests) in server.requests.groupBy { it.clientPort }) {
            assertEquals("server/proof", requests.first().path)
            assertEquals(2, requests.size)
        }
    }

    private fun paths() = server.requests.map { it.path }

    private fun setUp(pin: String? = fingerprint(ACTIVE)) {
        assertEquals(Enroller.Outcome.OK, enroller.setup(link(pin)))
        noProblems()
    }

    private fun refusal(status: Int, reason: String) =
        FakeEstServer.Answer(status, "$reason\n", mapOf("Enroll-Error" to reason, "Retry-After" to "86400"))

    @Test
    fun setupProvesEveryConnectionAndRegistersAKey() {
        setUp()
        everyConnectionWasProven()
        val state = store.load()!!
        assertEquals(listOf(fingerprint(ACTIVE), fingerprint(STANDBY)), state.serverKeys)
        assertEquals(setOf(state.slhDsaAlias), wrapping.keys.keys)
        val proofRequest = server.requests.first()
        assertEquals("POST", proofRequest.method)
        assertEquals("0", proofRequest.headers["content-length"])
        assertNull(proofRequest.headers["authorization"])
        assertNotNull(server.requests[1].headers["slh-dsa-key"])
    }

    @Test
    fun setupWithoutAProofSendsNoCode() {
        for (answer in listOf(
            { refusal(403, "device_disabled") },
            { refusal(403, "pq_key_exchange_required") },
            { FakeEstServer.Answer(404, "not found\n") },
            { FakeEstServer.Answer(200, ByteArray(49_920)) },
            { FakeEstServer.Answer(200, ByteArray(10)) },
            // An unknown key, a proof for another certificate, and one with a flipped bit.
            { proof(key = OTHER) },
            { proof(certificate = byteArrayOf(1)) },
            { proof().let { FakeEstServer.Answer(200, it.body.also { b -> b[40_000] = (b[40_000] + 1).toByte() }) } },
            { proof().let { FakeEstServer.Answer(200, it.body, mapOf("Connection" to "close")) } },
        )) {
            server.requests.clear()
            proofAnswer = answer
            val e = assertThrows(ServerProofException::class.java) { enroller.setup(link()) }
            assertEquals(listOf("server/proof"), paths())
            assertTrue(Enroller.setupLinkAdvice(e)!!.contains("can be tried again"))
            assertNull(store.load())
            assertTrue(wrapping.keys.isEmpty())
            assertTrue(folder.root.list()!!.isEmpty())
        }
        proofAnswer = null
        setUp()
    }

    @Test
    fun unprovenAnswersChangeNothing() {
        setUp()
        val before = store.load()!!
        for (answer in listOf(
            refusal(403, "device_disabled"), refusal(401, "unknown_cert"), refusal(403, "user_disabled"),
            refusal(429, "rate_limited"), refusal(503, "busy"), refusal(403, "pq_key_exchange_required"),
            FakeEstServer.Answer(403), FakeEstServer.Answer(404),
        )) {
            server.requests.clear()
            proofAnswer = { answer }
            assertEquals(Enroller.Outcome.RETRY, enroller.maintain(renewWifi = true))
            assertEquals(listOf("server/proof"), paths())
            val state = store.load()!!
            assertNull(state.problem)
            // Not the unproven answer's Retry-After.
            assertEquals(0, state.waitUntil)
            assertEquals(before.copy(lastError = state.lastError, lastErrorAt = state.lastErrorAt), state)
            assertTrue(state.lastError!!.contains("prove itself"))
        }
        proofAnswer = null
        assertEquals(Enroller.Outcome.OK, enroller.maintain(renewWifi = true))
        noProblems()
    }

    @Test
    fun aRefusalOnAProvenConnectionCounts() {
        setUp()
        refuse = { refusal(403, "device_disabled") }
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(renewWifi = true))
        assertEquals(Problem.DISABLED, store.load()!!.problem)
    }

    @Test
    fun aRefusedKeyExchangeIsNotADisabledDevice() {
        listed = null
        setUp(pin = null)
        refuse = { refusal(403, "pq_key_exchange_required") }
        assertEquals(Enroller.Outcome.LATER, enroller.maintain(renewWifi = true))
        assertNull(store.load()!!.problem)
        refuse = { refusal(403, "slh_dsa_key_required") }
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(renewWifi = true))
        assertEquals(Problem.NEEDS_SETUP, store.load()!!.problem)
    }

    @Test
    fun renewalReplacesTheKey() {
        deviceLife = 2 * hour
        setUp()
        val old = store.load()!!
        now += hour + hour / 2
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        noProblems()
        everyConnectionWasProven()
        val state = store.load()!!
        assertNotEquals(old.slhDsaAlias, state.slhDsaAlias)
        assertNull(state.previousSlhDsaAlias)
        assertEquals(setOf(state.slhDsaAlias), wrapping.keys.keys)
        assertEquals(listOf(state.slhDsaAlias), folder.root.list()!!.toList())
        val renewal = server.requests.single { it.path == "device/simplereenroll" }
        assertNotNull(renewal.headers["slh-dsa-signature"])
        assertNotNull(renewal.headers["slh-dsa-key"])
    }

    @Test
    fun aCredentialWithAKeyNeverRenewsWithoutOne() {
        deviceLife = 2 * hour
        setUp()
        val old = store.load()!!
        now += hour + hour / 2
        wrapping.createFailure = GeneralSecurityException("no key today")
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertFalse("device/simplereenroll" in paths())
        assertEquals(old.slhDsaAlias, store.load()!!.slhDsaAlias)
        assertNull(store.load()!!.problem)
    }

    @Test
    fun aServerWithoutAKeyGetsNoSlhDsaHeaders() {
        listed = null
        setUp(pin = null)
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertFalse("server/proof" in paths())
        assertTrue(server.requests.none { request -> request.headers.keys.any { it.startsWith("slh-dsa") } })
        assertTrue(wrapping.keys.isEmpty())
        noProblems()
    }

    @Test
    fun anEnrolledPhonePinsAfterAProofAndAddsAKey() {
        listed = null
        setUp(pin = null)
        assertNull(store.load()!!.slhDsaAlias)
        // The server gets a key. The user's check fetches it and adds an
        // SLH-DSA key to the credential in the same run.
        listed = listOf(fingerprint(ACTIVE), fingerprint(STANDBY))
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        noProblems()
        // The first pins are checked on the connection they came over.
        assertEquals(listOf("wifi/profile", "server/proof"), paths().take(2))
        assertEquals(server.requests[0].clientPort, server.requests[1].clientPort)
        val state = store.load()!!
        assertEquals(listed, state.serverKeys)
        assertNotNull(state.slhDsaAlias)
        assertTrue("device/simplereenroll" in paths())
        assertEquals("server/proof", paths()[2])
    }

    @Test
    fun aListTheServerCantProveIsNotPinned() {
        listed = listOf(fingerprint(OTHER))
        setUp(pin = null)
        assertEquals(emptyList<String>(), store.load()!!.serverKeys)
        assertEquals(1, wifi.installs.size)
        assertTrue(logs.any { it.startsWith("Not requiring server proofs yet") })
        // Nor does a server that closes the connection stop the renewal.
        listed = listOf(fingerprint(ACTIVE))
        proofAnswer = { FakeEstServer.Answer(404) }
        assertEquals(Enroller.Outcome.OK, enroller.maintain(renewWifi = true))
        assertEquals(emptyList<String>(), store.load()!!.serverKeys)
        proofAnswer = null
        assertEquals(Enroller.Outcome.OK, enroller.maintain(renewWifi = true))
        assertEquals(listed, store.load()!!.serverKeys)
    }

    @Test
    fun rotationFollowsTheListAndABadListChangesNothing() {
        setUp()
        val pins = store.load()!!.serverKeys
        for (bad in listOf(null, emptyList(), listOf("nonsense"), listOf(fingerprint(OTHER)))) {
            listed = bad
            assertEquals(Enroller.Outcome.OK, enroller.maintain(renewWifi = true))
            assertEquals(pins, store.load()!!.serverKeys)
        }
        // The standby key takes over, and a new standby key is listed.
        serverKey = STANDBY
        listed = listOf(fingerprint(STANDBY), fingerprint(OTHER))
        assertEquals(Enroller.Outcome.OK, enroller.maintain(renewWifi = true))
        assertEquals(listed, store.load()!!.serverKeys)
        // The first key no longer counts.
        serverKey = ACTIVE
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain(renewWifi = true))
        noProblems()
    }

    @Test
    fun aFailedSetupKeepsThePinsAndASuccessfulOneReplacesThem() {
        setUp()
        val before = store.load()!!
        // The new link's key counts for the setup, not the stored ones.
        assertThrows(ServerProofException::class.java) { enroller.setup(link(fingerprint(OTHER))) }
        assertEquals(before, store.load())
        slhDsa.publicKey(before.slhDsaAlias!!)
        listed = null
        setUp(pin = null)
        val after = store.load()!!
        assertEquals(emptyList<String>(), after.serverKeys)
        assertNull(after.slhDsaAlias)
        assertTrue(wrapping.keys.isEmpty())
    }

    @Test
    fun aRefusedEarlyRenewalWaitsForTheNextOsBuild() {
        listed = null
        setUp(pin = null)
        listed = listOf(fingerprint(ACTIVE))
        refuse = { if (it.path == "device/simplereenroll") refusal(400, "bad_slh_dsa_key") else null }
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertEquals("build-1", store.load()!!.slhDsaRefusedOn)
        assertNull(store.load()!!.slhDsaAlias)
        assertTrue(wrapping.keys.isEmpty())
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(emptyList<String>(), paths())
        refuse = { null }
        build = "build-2"
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertNotNull(store.load()!!.slhDsaAlias)
        assertNull(store.load()!!.slhDsaRefusedOn)
        noProblems()
    }

    /** An enrolled phone without ML-DSA and SLH-DSA keys, with a server that now has a key. */
    private fun setUpWithoutKeys() {
        listed = null
        mlDsa.createFailure = MlDsaUnavailableException("not yet")
        setUp(pin = null)
        listed = listOf(fingerprint(ACTIVE))
        mlDsa.createFailure = null
        server.requests.clear()
    }

    private fun renewals() = server.requests.filter { it.path == "device/simplereenroll" }

    @Test
    fun aRefusedMlDsaKeyDoesNotHoldUpTheSlhDsaKey() {
        setUpWithoutKeys()
        build = "build-2"
        refuse = { request ->
            if ("ml-dsa-key" in request.headers) refusal(400, "bad_ml_dsa_key") else null
        }
        // The first check has no pins yet when it starts, but both keys to add when it renews.
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertEquals(1, renewals().size)
        var state = store.load()!!
        assertEquals("build-2", state.mlDsaUnavailableOn)
        assertNull(state.slhDsaRefusedOn)
        assertNull(state.slhDsaAlias)

        // The next one adds the SLH-DSA key without the refused one.
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(2, renewals().size)
        assertFalse("ml-dsa-key" in renewals().last().headers)
        state = store.load()!!
        assertNotNull(state.slhDsaAlias)
        assertNull(state.mlDsaAlias)
        assertEquals("build-2", state.mlDsaUnavailableOn)
        noProblems()
    }

    @Test
    fun aRefusedSlhDsaKeyDoesNotHoldUpTheMlDsaKey() {
        setUpWithoutKeys()
        build = "build-2"
        refuse = { request ->
            if ("slh-dsa-key" in request.headers) refusal(400, "bad_slh_dsa_key") else null
        }
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertEquals("build-2", store.load()!!.slhDsaRefusedOn)
        assertNull(store.load()!!.mlDsaUnavailableOn)
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertNotNull(store.load()!!.mlDsaAlias)
        assertNull(store.load()!!.slhDsaAlias)
        // Nothing is left to add on this OS build.
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(emptyList<String>(), paths())
    }

    @Test
    fun keysFromAnUnusableProfileDoNotCount() {
        setUp()
        val state = store.load()!!
        val credential = ClientCredential(keys.keyPair(state.deviceAlias).private, state.deviceChain)
        val client = EstClient(
            server.url, server.caFingerprint, credential, serverKeys = listOf(fingerprint(ACTIVE)),
            exporter = exporter, sessionTickets = NoSessionTicketRefuser,
        )
        val list = "\"server_slh_dsa_keys\":[\"${fingerprint(ACTIVE)}\",\"${fingerprint(OTHER)}\"]"
        refuse = { FakeEstServer.Answer(200, "{$list}", mapOf("Content-Type" to "application/json")) }
        assertThrows(IllegalArgumentException::class.java) { client.wifiProfile() }
        assertEquals(listOf(fingerprint(ACTIVE)), client.serverKeys)
    }

    @Test
    fun aMissingKeyNeedsANewSetup() {
        setUp()
        wrapping.keys.clear()
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(renewWifi = true))
        assertEquals(Problem.NEEDS_SETUP, store.load()!!.problem)
    }

    @Test
    fun forgetDeletesTheKeys() {
        setUp()
        enroller.forget()
        assertTrue(wrapping.keys.isEmpty())
        assertTrue(folder.root.list()!!.isEmpty())
    }

    @Test
    fun storedKeysAreEncryptedAndDamageCountsAsMissing() {
        val alias = slhDsa.create()
        val file = File(folder.root, alias)
        val publicKey = slhDsa.publicKey(alias)
        val message = "message".toByteArray()
        assertTrue(SlhDsa.verify(publicKey, message, slhDsa.sign(alias, message)))
        val stored = StoredKey.decode(file.readBytes())
        val privateKey = wrapping.decrypt(alias, WrappingKeys.Encrypted(stored.iv, stored.ciphertext))
        assertArrayEquals(publicKey, privateKey.copyOfRange(64, 128))
        assertFalse(Hex.encode(file.readBytes()).contains(Hex.encode(privateKey.copyOf(32))))
        // Left over from a write that was interrupted.
        File(folder.root, "slhdsa-x.tmp").writeBytes(ByteArray(3))
        slhDsa.deleteOthers(setOf(alias))
        assertEquals(listOf(alias), folder.root.list()!!.toList())
        val intact = file.readBytes()
        val changed = stored.ciphertext.also { it[0] = (it[0] + 1).toByte() }
        file.writeBytes(StoredKey(alias, stored.iv, changed, publicKey).encode())
        assertThrows(MissingDeviceKeyException::class.java) { slhDsa.sign(alias, message) }
        for (damaged in listOf(
            StoredKey(alias, ByteArray(0), stored.ciphertext, publicKey),
            StoredKey(alias, stored.iv, ByteArray(0), publicKey),
            StoredKey(alias, stored.iv, stored.ciphertext.copyOf(100), publicKey),
        )) {
            file.writeBytes(damaged.encode())
            assertThrows(MissingDeviceKeyException::class.java) { slhDsa.publicKey(alias) }
            assertThrows(MissingDeviceKeyException::class.java) { slhDsa.sign(alias, message) }
        }
        file.writeBytes(intact.copyOf(50))
        assertThrows(MissingDeviceKeyException::class.java) { slhDsa.sign(alias, message) }
        // A key whose file can't take its name leaves nothing behind.
        File(folder.root, "$alias.tmp").writeBytes(ByteArray(3))
        slhDsa.delete(alias)
        assertTrue(folder.root.list()!!.isEmpty())
    }

    @Test
    fun stateFromBeforeServerKeysLoads() {
        listed = null
        setUp(pin = null)
        val json = store.load()!!.toJson()
        json.remove("server_slh_dsa_keys")
        val state = EnrollmentState.fromJson(json)
        assertEquals(emptyList<String>(), state.serverKeys)
        assertNull(state.slhDsaAlias)
    }

    @Test
    fun linkPinIsParsed() {
        assertEquals(fingerprint(ACTIVE), link().serverKey)
        assertEquals(fingerprint(ACTIVE), link(fingerprint(ACTIVE).uppercase()).serverKey)
        assertNull(link(null).serverKey)
        assertThrows(IllegalArgumentException::class.java) { link("abc") }
        assertThrows(IllegalArgumentException::class.java) { link("") }
    }

    private companion object {
        val ACTIVE = SlhDsa.generateKeyPair()
        val STANDBY = SlhDsa.generateKeyPair()
        val OTHER = SlhDsa.generateKeyPair()

        fun fingerprint(key: SlhDsa.KeyPair) = Hex.encode(sha256(key.publicKey))
    }
}
