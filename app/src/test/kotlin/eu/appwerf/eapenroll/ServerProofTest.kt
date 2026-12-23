package eu.appwerf.eapenroll

import java.util.Date
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The server proof and the pinned server keys, with real SLH-DSA on both
 * ends.
 */
class ServerProofTest {
    private val server = FakeEstServer()
    private val keys = MemoryKeys()
    private val mlDsa = MemoryMlDsaKeys()
    private val store = MemoryStore()
    private val wifi = RecordingWifi()
    private val logs = ArrayList<String>()
    private var now = System.currentTimeMillis()
    private val day = 86_400_000L
    private val code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** Stands for the TLS exporter: the same on both ends, different for each label. */
    private val exporter = TlsExporter { _, label, length ->
        val seed = sha256(label.toByteArray())
        ByteArray(length) { seed[it % seed.size] }
    }
    private lateinit var enroller: Enroller
    private val wifiCa = TestPki.root("Wi-Fi CA")
    private val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))

    private var serverKey = ACTIVE
    private var listed: List<String>? = listOf(fingerprint(ACTIVE), fingerprint(STANDBY))

    /** The answer to `server/proof`; null for a correct proof. */
    private var proofAnswer: (() -> FakeEstServer.Answer)? = null

    /** Answers a request (other than the proof) instead of the normal answer, if not null. */
    private var refuse: ((FakeEstServer.Request) -> FakeEstServer.Answer?) = { null }

    @Before
    fun start() {
        enroller = Enroller(
            keys, wifi, store, log = { logs += it }, clock = { now }, mlDsaKeys = mlDsa,
            exporter = exporter, sessionTickets = NoSessionTicketRefuser,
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
        return when (request.path) {
            "device/simpleenroll", "device/simplereenroll" -> {
                val leaf = TestPki.leaf(
                    server.deviceCa, "alice", java.security.KeyPair(FakeEstServer.csrKey(request), null),
                    // The fake server's TLS checks it against the real time.
                    Date(System.currentTimeMillis() - 3_600_000), Date(now + 300 * day),
                )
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
    }

    private fun refusal(status: Int, reason: String) =
        FakeEstServer.Answer(status, "$reason\n", mapOf("Enroll-Error" to reason, "Retry-After" to "86400"))

    @Test
    fun setupProvesEveryConnection() {
        setUp()
        everyConnectionWasProven()
        val state = store.load()!!
        assertEquals(listOf(fingerprint(ACTIVE), fingerprint(STANDBY)), state.serverKeys)
        val proofRequest = server.requests.first()
        assertEquals("POST", proofRequest.method)
        assertEquals("0", proofRequest.headers["content-length"])
        assertNull(proofRequest.headers["authorization"])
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
    }

    @Test
    fun aServerWithoutAKeyIsNotAskedForAProof() {
        listed = null
        setUp(pin = null)
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertFalse("server/proof" in paths())
    }

    @Test
    fun anEnrolledPhonePinsAfterAProof() {
        listed = null
        setUp(pin = null)
        // The server gets a key, which the user's check fetches.
        listed = listOf(fingerprint(ACTIVE), fingerprint(STANDBY))
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        // The first pins are checked on the connection they came over.
        assertEquals(listOf("wifi/profile", "server/proof"), paths().take(2))
        assertEquals(server.requests[0].clientPort, server.requests[1].clientPort)
        assertEquals(listed, store.load()!!.serverKeys)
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
    }

    @Test
    fun aFailedSetupKeepsThePinsAndASuccessfulOneReplacesThem() {
        setUp()
        val before = store.load()!!
        // The new link's key counts for the setup, not the stored ones.
        assertThrows(ServerProofException::class.java) { enroller.setup(link(fingerprint(OTHER))) }
        assertEquals(before, store.load())
        listed = null
        setUp(pin = null)
        assertEquals(emptyList<String>(), store.load()!!.serverKeys)
    }

    @Test
    fun stateFromBeforeServerKeysLoads() {
        listed = null
        setUp(pin = null)
        val json = store.load()!!.toJson()
        json.remove("server_slh_dsa_keys")
        assertEquals(emptyList<String>(), EnrollmentState.fromJson(json).serverKeys)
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
