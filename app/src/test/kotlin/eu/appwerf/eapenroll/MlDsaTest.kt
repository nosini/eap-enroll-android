package eu.appwerf.eapenroll

import java.security.ProviderException
import java.util.Date
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** ML-DSA request signatures, key handling and the answers around them. */
class MlDsaTest {
    private val server = FakeEstServer()
    private val keys = MemoryKeys()
    private val mlDsa = MemoryMlDsaKeys()
    private val store = MemoryStore()
    private val wifi = RecordingWifi()
    private var now = System.currentTimeMillis()
    private var build = "build-1"
    private val code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val day = 86_400_000L
    private val exporterValue = ByteArray(32) { (it + 1).toByte() }
    private val enroller = Enroller(
        keys, wifi, store, log = { println("ml-dsa test: $it") }, clock = { now },
        mlDsaKeys = mlDsa, osBuild = { build },
        exporter = TlsExporter { _, _, _ -> exporterValue.copyOf() },
        sessionTickets = NoSessionTicketRefuser,
    )
    private val wifiCa = TestPki.root("Wi-Fi CA")
    private val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))
    private val link = SetupUri.parse(
        "eapenroll://setup?v=1&url=${server.url}&ca=${server.caFingerprint}&code=$code",
    )

    @Before
    fun configureServer() {
        server.exporter = exporterValue
        server.mlDsaKeys = mlDsa
        server.mlDsaSecret = { request ->
            val state = store.load()
            val alias = state?.mlDsaAlias
            if (state != null && request.clientCertificate == state.deviceChain[0]) {
                alias?.let(mlDsa::secret)
            } else {
                null
            }
        }
        answerDefault()
    }

    @After
    fun stop() = server.close()

    /** A certificate for the CSR in [request], valid now, due after 20 minutes but valid past the test's jump. */
    private fun issueDevice(request: FakeEstServer.Request) =
        FakeEstServer.issue(
            request, server.deviceCa, "alice",
            Date(System.currentTimeMillis() - 3_600_000), Date(now + 3_600_000),
        )

    private fun issueWifi(request: FakeEstServer.Request) =
        FakeEstServer.issue(request, wifiCa, "alice", Date(now - day), Date(now + 400 * day))

    private fun answerDefault() {
        server.answer = { request ->
            when (request.path) {
                "device/simpleenroll" -> issueDevice(request)
                "device/simplereenroll" -> issueDevice(request)
                "wifi/profile" -> FakeEstServer.profile(profile)
                "wifi/simpleenroll" -> issueWifi(request)
                "wifi/confirm" -> FakeEstServer.Answer(204)
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
    }

    private fun setupWithKey() {
        assertEquals(Enroller.Outcome.OK, enroller.setup(link))
        assertTrue(server.mlDsaProblems.toString(), server.mlDsaProblems.isEmpty())
    }

    private fun setupWithoutKey() {
        mlDsa.createFailure = MlDsaUnavailableException("no ML-DSA here")
        assertEquals(Enroller.Outcome.OK, enroller.setup(link))
        mlDsa.createFailure = null
    }

    private fun answer(status: Int, reason: String) {
        server.answer = { FakeEstServer.Answer(status, "$reason\n", mapOf("Enroll-Error" to reason)) }
    }

    @Test
    fun requestSignatureHasTheServerLayout() {
        val exporter = ByteArray(32) { it.toByte() }
        val certificate = byteArrayOf(1, 2, 3)
        val body = "body".toByteArray()
        val method = "POST"
        val path = "/.well-known/est/wifi/simpleenroll"
        val expected = "eap-enroll request signature v1".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) + exporter + sha256(certificate) + sha256(body) +
            "$method $path".toByteArray(Charsets.US_ASCII)
        assertArrayEquals(
            expected,
            RequestSignature.message(exporter, certificate, body, method, path),
        )

        // No client certificate in setup: 32 zero bytes instead of its hash.
        val withoutCertificate = RequestSignature.message(exporter, null, null, "POST", "/.well-known/est/device/simpleenroll")
        val expectedWithout = "eap-enroll request signature v1".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) + exporter + ByteArray(32) + sha256(ByteArray(0)) +
            "POST /.well-known/est/device/simpleenroll".toByteArray(Charsets.US_ASCII)
        assertArrayEquals(expectedWithout, withoutCertificate)
    }

    @Test
    fun setupRegistersAndUsesAnMlDsaKey() {
        setupWithKey()

        val state = store.load()!!
        assertNotNull(state.mlDsaAlias)
        assertNull(state.mlDsaUnavailableOn)
        assertTrue(mlDsa.exists(state.mlDsaAlias!!))
        // The same challenge as the device key: SHA-256 of the code.
        assertArrayEquals(sha256(code.toByteArray()), mlDsa.challenges.single())
        assertArrayEquals(keys.challenges.single(), mlDsa.challenges.single())

        val setupRequest = server.requests.single { it.path == "device/simpleenroll" }
        assertNotNull(setupRequest.headers["ml-dsa-key"])
        assertNotNull(setupRequest.headers["ml-dsa-key-proof"])
        assertNull(setupRequest.headers["ml-dsa-signature"])
        // Every authenticated request after enrollment is signed.
        val authenticated = server.requests.filter { it.path != "device/simpleenroll" }
        assertTrue(authenticated.isNotEmpty())
        authenticated.forEach { assertNotNull(it.path, it.headers["ml-dsa-signature"]) }
        assertTrue(server.mlDsaProblems.toString(), server.mlDsaProblems.isEmpty())
    }

    @Test
    fun setupWithoutAMlDsaKeyEnrollsAnyway() {
        setupWithoutKey()

        val state = store.load()!!
        assertNull(state.mlDsaAlias)
        assertEquals("build-1", state.mlDsaUnavailableOn)
        val setupRequest = server.requests.single { it.path == "device/simpleenroll" }
        assertNull(setupRequest.headers["ml-dsa-key"])
        assertNull(setupRequest.headers["ml-dsa-key-proof"])
        server.requests.forEach { assertNull(it.path, it.headers["ml-dsa-signature"]) }
    }

    @Test
    fun renewalSignsWithTheOldKeyAndProvesTheNewOne() {
        setupWithKey()
        val old = store.load()!!
        val oldAlias = old.mlDsaAlias!!
        val oldCertificate = old.deviceChain[0]
        now += 45 * 60_000L
        server.requests.clear()
        // Without a profile the new credential isn't used yet, so the
        // previous aliases are still there to inspect.
        server.answer = { request ->
            if (request.path == "wifi/profile") FakeEstServer.Answer(404) else issueDefault(request)
        }

        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        var state = store.load()!!
        val newAlias = state.mlDsaAlias!!
        assertEquals(old.deviceAlias, state.previousDeviceAlias)
        assertEquals(oldAlias, state.previousMlDsaAlias)
        assertTrue(newAlias != oldAlias)
        assertTrue(mlDsa.exists(oldAlias))
        assertTrue(mlDsa.exists(newAlias))
        assertTrue(server.mlDsaProblems.toString(), server.mlDsaProblems.isEmpty())

        val renewal = server.requests.single { it.path == "device/simplereenroll" }
        assertEquals(oldCertificate, renewal.clientCertificate)
        assertNotNull(renewal.headers["ml-dsa-signature"])
        assertNotNull(renewal.headers["ml-dsa-key"])
        assertNotNull(renewal.headers["ml-dsa-key-proof"])

        // The next authenticated request retires the old credential and its key.
        server.requests.clear()
        answerDefault()
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        state = store.load()!!
        assertNull(state.previousDeviceAlias)
        assertNull(state.previousMlDsaAlias)
        assertFalse(mlDsa.exists(oldAlias))
        assertTrue(mlDsa.exists(newAlias))
        assertTrue(oldAlias in mlDsa.deleted)
    }

    private fun issueDefault(request: FakeEstServer.Request): FakeEstServer.Answer =
        when (request.path) {
            "device/simplereenroll" -> issueDevice(request)
            "wifi/simpleenroll" -> issueWifi(request)
            "wifi/profile" -> FakeEstServer.profile(profile)
            "wifi/confirm" -> FakeEstServer.Answer(204)
            else -> FakeEstServer.Answer(503, "unavailable\n")
        }

    @Test
    fun failedRenewalDeletesTheNewMlDsaKey() {
        setupWithKey()
        val oldAlias = store.load()!!.mlDsaAlias!!
        now += 45 * 60_000L
        server.requests.clear()
        server.answer = { if (it.path == "device/simplereenroll") FakeEstServer.Answer(500) else FakeEstServer.Answer(503) }

        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        val state = store.load()!!
        assertEquals(oldAlias, state.mlDsaAlias)
        assertTrue(mlDsa.created.last() in mlDsa.deleted)
        assertTrue(mlDsa.exists(oldAlias))
    }

    @Test
    fun mlDsaCreationFailureLeavesACredentialThatHasOneUsable() {
        setupWithKey()
        val old = store.load()!!
        val oldAlias = old.mlDsaAlias!!
        now += 45 * 60_000L
        server.requests.clear()
        mlDsa.createFailure = ProviderException("TEE failed")

        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        val state = store.load()!!
        assertEquals(old.deviceAlias, state.deviceAlias)
        assertEquals(old.deviceChain[0], state.deviceChain[0])
        assertEquals(oldAlias, state.mlDsaAlias)
        assertTrue(mlDsa.exists(oldAlias))
        assertNull(state.problem)
        assertTrue(server.requests.none { it.path == "device/simplereenroll" })
        // The device key made before the ML-DSA failure is gone too.
        assertEquals(1, keys.keys.size)
    }

    @Test
    fun earlyRenewalAddsAKeyOnceTheOsCanMakeOne() {
        setupWithoutKey()
        assertEquals("build-1", store.load()!!.mlDsaUnavailableOn)
        val created = mlDsa.created.size
        server.requests.clear()

        // Same OS build: don't ask again.
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertTrue(server.requests.isEmpty())
        assertEquals(created, mlDsa.created.size)
        assertNull(store.load()!!.mlDsaAlias)

        // An update changes the build: renew right away to add a key.
        build = "build-2"
        val oldCertificate = store.load()!!.deviceChain[0]
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        val state = store.load()!!
        assertNotNull(state.mlDsaAlias)
        assertNull(state.mlDsaUnavailableOn)
        assertArrayEquals(sha256(oldCertificate.encoded), mlDsa.challenges.last())
        assertArrayEquals(sha256(oldCertificate.encoded), keys.challenges.last())
        assertNotNull(server.requests.single { it.path == "device/simplereenroll" }.headers["ml-dsa-key"])
        assertTrue(server.mlDsaProblems.toString(), server.mlDsaProblems.isEmpty())
    }

    @Test
    fun aRefusedEarlyRenewalWaitsForTheNextOsBuild() {
        setupWithoutKey()
        build = "build-2"
        val alias = store.load()!!.deviceAlias
        server.answer = { request ->
            if (request.path == "device/simplereenroll") {
                FakeEstServer.Answer(400, "bad_ml_dsa_key\n", mapOf("Enroll-Error" to "bad_ml_dsa_key"))
            } else {
                FakeEstServer.Answer(204)
            }
        }
        server.requests.clear()

        // The credential works as it is: no error, and no new keys on the next check.
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        var state = store.load()!!
        assertEquals(alias, state.deviceAlias)
        assertNull(state.mlDsaAlias)
        assertEquals("build-2", state.mlDsaUnavailableOn)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })
        val created = mlDsa.created.size
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(created, mlDsa.created.size)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })
        state = store.load()!!
        assertNull(state.lastError)
    }

    @Test
    fun aTemporarilyFailedEarlyRenewalIsRetried() {
        setupWithoutKey()
        build = "build-2"
        val alias = store.load()!!.deviceAlias
        server.answer = { request ->
            if (request.path == "device/simplereenroll") {
                FakeEstServer.Answer(400, "bad_attestation\n", mapOf("Enroll-Error" to "bad_attestation"))
            } else {
                FakeEstServer.Answer(204)
            }
        }
        server.requests.clear()

        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        var state = store.load()!!
        assertEquals(alias, state.deviceAlias)
        assertNull(state.mlDsaAlias)
        // The key was made; only the renewal failed, and not for good.
        assertNull(state.mlDsaUnavailableOn)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })

        // Retried on the same build, not put off until an OS update.
        answerDefault()
        server.requests.clear()
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        state = store.load()!!
        assertNotNull(state.mlDsaAlias)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })
    }

    @Test
    fun anAttestationRefusedEarlyRenewalWaitsForTheNextOsBuild() {
        setupWithoutKey()
        build = "build-2"
        val alias = store.load()!!.deviceAlias
        server.answer = { request ->
            if (request.path == "device/simplereenroll") {
                FakeEstServer.Answer(403, "attestation_refused\n", mapOf("Enroll-Error" to "attestation_refused"))
            } else {
                FakeEstServer.Answer(204)
            }
        }
        server.requests.clear()

        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        var state = store.load()!!
        assertEquals(alias, state.deviceAlias)
        assertNull(state.mlDsaAlias)
        assertEquals("build-2", state.mlDsaUnavailableOn)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })

        val created = mlDsa.created.size
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(created, mlDsa.created.size)
        assertEquals(1, server.requests.count { it.path == "device/simplereenroll" })
    }

    @Test
    fun aFailedDeviceKeyDeletesAPreparedMlDsaKey() {
        setupWithoutKey()
        build = "build-2"
        val before = store.load()!!
        keys.createFailure = ProviderException("Keystore failed")
        server.requests.clear()

        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        val after = store.load()!!
        assertEquals(before.deviceAlias, after.deviceAlias)
        assertNull(after.mlDsaAlias)
        assertNull(after.mlDsaUnavailableOn)
        val prepared = mlDsa.created.last()
        assertTrue(prepared in mlDsa.deleted)
        assertFalse(mlDsa.exists(prepared))
        assertTrue(server.requests.none { it.path == "device/simplereenroll" })
    }

    @Test
    fun requiringAnMlDsaKeyNeedsANewSetup() {
        setupWithKey()
        now += 45 * 60_000L
        server.requests.clear()
        answer(403, "ml_dsa_key_required")

        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(Problem.NEEDS_SETUP, store.load()!!.problem)
        assertTrue(store.load()!!.lastError!!.contains("Android 17 QPR1"))
    }

    @Test
    fun aBadSignatureIsRetriedByTheDailyCheck() {
        setupWithKey()
        now += 45 * 60_000L
        server.requests.clear()
        answer(401, "bad_signature")

        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        val state = store.load()!!
        assertNull(state.problem)
        assertTrue(state.lastError!!.contains("request signature"))
    }

    @Test
    fun aBadNewMlDsaKeyKeepsTheCurrentCredential() {
        setupWithKey()
        val oldAlias = store.load()!!.mlDsaAlias!!
        now += 45 * 60_000L
        server.requests.clear()
        answer(400, "bad_ml_dsa_key")

        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        val state = store.load()!!
        assertNull(state.problem)
        assertEquals(oldAlias, state.mlDsaAlias)
        assertTrue(mlDsa.exists(oldAlias))
        assertTrue(state.lastError!!.contains("ML-DSA key"))
    }

    @Test
    fun forgetAndCleanupCoverMlDsaKeys() {
        setupWithKey()
        val alias = store.load()!!.mlDsaAlias!!
        val extra = mlDsa.create(ByteArray(4) { 9 })
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertFalse(mlDsa.exists(extra))
        assertTrue(mlDsa.exists(alias))

        enroller.forget()
        assertNull(store.load())
        assertTrue(mlDsa.created.all { it in mlDsa.deleted })
        assertFalse(mlDsa.exists(alias))
    }

    @Test
    fun aMissingMlDsaKeyNeedsANewSetup() {
        setupWithKey()
        mlDsa.delete(store.load()!!.mlDsaAlias!!)

        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(renewWifi = true))
        assertEquals(Problem.NEEDS_SETUP, store.load()!!.problem)
    }

    @Test
    fun setupLinkAdviceForTheMlDsaReasons() {
        val required = Enroller.setupLinkAdvice(
            EstException(403, "required", reason = "ml_dsa_key_required"),
        )!!
        assertTrue(required.contains("wasn't used up"))
        assertTrue(required.contains("Android 17 QPR1"))
        assertTrue(
            Enroller.setupLinkAdvice(EstException(400, "bad key", reason = "bad_ml_dsa_key"))!!
                .contains("wasn't used up"),
        )
    }
}

class MlDsaStateTest {
    private val root = TestPki.root("Test Root")
    private val device = TestPki.leaf(root, "alice")

    @Test
    fun mlDsaFieldsRoundTrip() {
        val state = EnrollmentState(
            "https://enroll.example.org", "ab".repeat(32), "device-1", listOf(device),
            previousDeviceAlias = "device-0",
            mlDsaAlias = "mldsa-1",
            previousMlDsaAlias = "mldsa-0",
            mlDsaUnavailableOn = "build-1",
        )
        assertEquals(state, EnrollmentState.fromJson(JSONObject(state.toJson().toString())))
    }

    @Test
    fun oldStateWithoutMlDsaFieldsLoads() {
        val state = EnrollmentState("https://enroll.example.org", "ab".repeat(32), "device-1", listOf(device))
        val json = state.toJson().apply {
            remove("ml_dsa_alias")
            remove("previous_ml_dsa_alias")
            remove("ml_dsa_unavailable_on")
        }
        val parsed = EnrollmentState.fromJson(json)
        assertNull(parsed.mlDsaAlias)
        assertNull(parsed.previousMlDsaAlias)
        assertNull(parsed.mlDsaUnavailableOn)
    }
}
