package eu.appwerf.eapenroll

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.util.Base64
import java.util.Date
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * How the enroller reacts to the server's error answers (the server's
 * docs/protocol.md), against a local server that answers with canned
 * errors. The device credential is due for renewal, so the first request of
 * every check is `device/simplereenroll`.
 */
class RefusalTest {
    private val server = FakeEstServer()
    private val keys = MemoryKeys()
    private val store = MemoryStore()
    private val wifi = RecordingWifi()
    private var now = System.currentTimeMillis()
    private val enroller = Enroller(
        keys, wifi, store, log = { println(it) }, clock = { now }, sessionTickets = NoSessionTicketRefuser,
    )
    private lateinit var credential: java.security.cert.X509Certificate
    private val day = 86_400_000L
    private val wifiCa = TestPki.root("Wi-Fi CA")

    /** Enrolled, with a device credential due for renewal and a Wi-Fi certificate that isn't. */
    @Before
    fun enrolled() {
        val deviceCa = server.deviceCa
        val alias = keys.create()
        credential = TestPki.leaf(
            deviceCa, "alice", keys.keyPair(alias),
            notBefore = Date(now - 300 * day), notAfter = Date(now + 65 * day),
        )
        val wifiCert = TestPki.leaf(wifiCa, "alice", notBefore = Date(now - day), notAfter = Date(now + 59 * day))
        store.save(EnrollmentState(
            server.url, server.caFingerprint, alias, listOf(credential, deviceCa.cert),
            wifiChain = listOf(wifiCert, wifiCa.cert),
        ))
    }

    @After
    fun stop() = server.close()

    private fun answer(status: Int, vararg headers: Pair<String, String>) {
        server.answer = { FakeEstServer.Answer(status, "refused\n", headers.toMap()) }
    }

    @Test
    fun renewalSendsAttestationForTheCurrentCredential() {
        answer(403, "Enroll-Error" to "attestation_refused")
        assertEquals(Enroller.Outcome.LATER, enroller.maintain())

        val request = server.requests.single()
        assertEquals("device/simplereenroll", request.path)
        assertArrayEquals(sha256(credential.encoded), keys.challenges.last())
        val header = request.headers["key-attestation"]!!
        assertFalse(header.contains('\n'))
        val der = Base64.getDecoder().decode(header)
        // The chain for the CSR's key, leaf first.
        val chain = CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(der)).toList()
        assertEquals(2, chain.size)
        assertArrayEquals(keys.created.last().public.encoded, chain[0].publicKey.encoded)

        // The current credential stays, the refused key is gone, and nothing stops.
        val state = store.load()!!
        assertNull(state.problem)
        assertTrue(state.lastError!!.contains("attestation"))
        assertEquals(setOf(state.deviceAlias), keys.keys.keys)
    }

    @Test
    fun refusedAttestationDoesNotHoldUpWifiRenewal() {
        val old = TestPki.leaf(wifiCa, "alice", notBefore = Date(now - 45 * day), notAfter = Date(now + 15 * day))
        store.save(store.load()!!.copy(wifiChain = listOf(old, wifiCa.cert)))
        server.answer = {
            if (it.path == "device/simplereenroll") {
                FakeEstServer.Answer(403, "key attestation refused\n", mapOf("Enroll-Error" to "attestation_refused"))
            } else {
                FakeEstServer.Answer(503, "unavailable\n")
            }
        }
        // The Wi-Fi renewal is tried with the current credential; its failure decides what happens next.
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("device/simplereenroll", "wifi/profile"), server.requests.map { it.path })
        assertNull(store.load()!!.problem)
    }

    /** The Wi-Fi certificate is due as well; the server answers the device renewal with [deviceRenewal]. */
    private fun wifiDueAndDeviceRenewal(deviceRenewal: FakeEstServer.Answer) {
        val old = TestPki.leaf(wifiCa, "alice", notBefore = Date(now - 45 * day), notAfter = Date(now + 15 * day))
        store.save(store.load()!!.copy(wifiChain = listOf(old, wifiCa.cert)))
        val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))
        server.answer = {
            when (it.path) {
                "device/simplereenroll" -> deviceRenewal
                "wifi/profile" -> FakeEstServer.profile(profile)
                "wifi/simpleenroll" -> FakeEstServer.issue(it, wifiCa, "alice")
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
    }

    private fun assertWifiRenewedWithCurrentCredential(paths: List<String>, reason: String) {
        assertEquals(reason, paths, server.requests.map { it.path })
        server.requests.forEach { assertEquals(reason, credential, it.clientCertificate) }
        assertEquals(reason, 1, wifi.installs.size)
        val state = store.load()!!
        assertEquals(reason, credential, state.deviceChain[0])
        assertNull(reason, state.previousDeviceAlias)
        assertEquals(reason, wifi.installs[0].chain[0], state.wifiChain!![0])
        assertNull(reason, state.problem)
        assertTrue(reason, state.lastError!!.contains(reason))
        assertEquals(reason, setOf(state.deviceAlias), keys.keys.keys)
    }

    @Test
    fun attestationProblemsDoNotHoldUpWifiRenewal() {
        for ((answer, outcome) in listOf(
            FakeEstServer.Answer(400, "attestation required\n", mapOf("Enroll-Error" to "bad_attestation")) to Enroller.Outcome.RETRY,
            FakeEstServer.Answer(502, "no status list\n", mapOf("Enroll-Error" to "attestation_status_unavailable")) to Enroller.Outcome.RETRY,
            FakeEstServer.Answer(403, "refused\n", mapOf("Enroll-Error" to "attestation_refused")) to Enroller.Outcome.LATER,
        )) {
            val reason = answer.headers.getValue("Enroll-Error")
            server.requests.clear()
            wifi.installs.clear()
            wifiDueAndDeviceRenewal(answer)
            assertEquals(reason, outcome, enroller.maintain())
            assertWifiRenewedWithCurrentCredential(listOf("device/simplereenroll", "wifi/profile", "wifi/simpleenroll"), reason)
        }
    }

    @Test
    fun failedDeviceKeyDoesNotHoldUpWifiRenewal() {
        wifiDueAndDeviceRenewal(FakeEstServer.Answer(500))
        keys.createFailure = java.security.ProviderException("StrongBox failed")
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertWifiRenewedWithCurrentCredential(listOf("wifi/profile", "wifi/simpleenroll"), "StrongBox failed")
    }

    @Test
    fun otherDeviceRenewalErrorsStopTheCheck() {
        // A request the server turned down as malformed won't pass soon;
        // only 5xx are retried soon.
        for ((answer, outcome) in listOf(
            FakeEstServer.Answer(400, "bad CSR\n", mapOf("Enroll-Error" to "bad_csr")) to Enroller.Outcome.LATER,
            FakeEstServer.Answer(413, "too large\n", mapOf("Enroll-Error" to "body_too_large")) to Enroller.Outcome.LATER,
            FakeEstServer.Answer(404) to Enroller.Outcome.LATER,
            FakeEstServer.Answer(500) to Enroller.Outcome.RETRY,
        )) {
            val label = "${answer.status} ${answer.headers["Enroll-Error"]}"
            server.requests.clear()
            wifi.installs.clear()
            wifiDueAndDeviceRenewal(answer)
            assertEquals(label, outcome, enroller.maintain())
            assertEquals(label, listOf("device/simplereenroll"), server.requests.map { it.path })
            assertTrue(label, wifi.installs.isEmpty())
            assertNull(label, store.load()!!.problem)
        }
    }

    @Test
    fun tooManyRequestsWaitsForRetryAfter() {
        answer(429, "Retry-After" to "120", "Enroll-Error" to "too_many_certificates")
        assertEquals(Enroller.Outcome.WAIT, enroller.maintain())
        assertEquals(now + 120_000, store.load()!!.waitUntil)

        // Not even a check started by the user goes out before then.
        now += 60_000
        assertEquals(Enroller.Outcome.WAIT, enroller.maintain(byUser = true))
        assertEquals(1, server.requests.size)

        now += 61_000
        answer(502)
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(2, server.requests.size)
        assertEquals(0, store.load()!!.waitUntil)
    }

    @Test
    fun largeErrorPageKeepsTheRefusal() {
        server.answer = {
            FakeEstServer.Answer(429, "slow down\n" + "x".repeat(300 * 1024), mapOf("Retry-After" to "120"))
        }
        assertEquals(Enroller.Outcome.WAIT, enroller.maintain())
        val state = store.load()!!
        assertEquals(now + 120_000, state.waitUntil)
        assertTrue(state.lastError!!.contains("slow down"))
    }

    @Test
    fun tooManyRequestsWithoutRetryAfterWaitsAWhile() {
        answer(429)
        assertEquals(Enroller.Outcome.WAIT, enroller.maintain())
        assertTrue(store.load()!!.waitUntil >= now + 60_000)
    }

    @Test
    fun nonsensicalRetryAfterTakesTheDefaultOrTheCap() {
        for ((header, wait) in listOf(
            "-120" to 15 * 60_000L,
            "0" to 15 * 60_000L,
            "120" to 120_000L,
            Long.MAX_VALUE.toString() to 24 * 3_600_000L,
        )) {
            server.requests.clear()
            store.save(store.load()!!.copy(waitUntil = 0))
            answer(429, "Retry-After" to header)
            assertEquals(header, Enroller.Outcome.WAIT, enroller.maintain())
            assertEquals(header, now + wait, store.load()!!.waitUntil)
        }
    }

    @Test
    fun disabledUserIsRetriedOnlyByTheUser() {
        answer(403, "Enroll-Error" to "user_disabled")
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(Problem.USER_DISABLED, store.load()!!.problem)
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(1, server.requests.size)

        // Still disabled, then a network-side failure: stays stopped for the background.
        answer(502)
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain(byUser = true))
        assertEquals(2, server.requests.size)
        assertEquals(Problem.USER_DISABLED, store.load()!!.problem)
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(2, server.requests.size)
    }

    /** A disabled account, with a device credential that isn't due and a Wi-Fi certificate that isn't either. */
    private fun userDisabledNothingDue() {
        pendingConfirmation(wifiNotAfter = now + 50 * day)
        store.save(store.load()!!.copy(confirmPending = false, connectedAfterInstall = false, problem = Problem.USER_DISABLED))
    }

    private val radiusProfile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))

    @Test
    fun disabledUserWithNothingDueIsCheckedWithTheServer() {
        userDisabledNothingDue()
        answer(403, "Enroll-Error" to "user_disabled")
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(byUser = true))
        assertEquals(listOf("wifi/profile"), server.requests.map { it.path })
        assertEquals(Problem.USER_DISABLED, store.load()!!.problem)

        server.answer = { FakeEstServer.profile(radiusProfile) }
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        assertNull(store.load()!!.problem)
    }

    @Test
    fun disabledUserStaysSoWithoutProof() {
        userDisabledNothingDue()
        answer(404)
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(byUser = true))
        assertEquals(Problem.USER_DISABLED, store.load()!!.problem)
    }

    @Test
    fun enabledAgainEvenWhenTheRestOfTheCheckFails() {
        // Device credential due (from @Before); its attestation is refused.
        // Without a profile (404) the check doesn't get through earlier, so
        // the refused renewal itself has to prove the account is enabled.
        store.save(store.load()!!.copy(problem = Problem.USER_DISABLED))
        server.answer = {
            when (it.path) {
                "wifi/profile" -> FakeEstServer.Answer(404)
                else -> FakeEstServer.Answer(403, "refused\n", mapOf("Enroll-Error" to "attestation_refused"))
            }
        }
        assertEquals(Enroller.Outcome.LATER, enroller.maintain(byUser = true))
        assertEquals(listOf("wifi/profile", "device/simplereenroll"), server.requests.map { it.path })
        assertNull(store.load()!!.problem)

        // Nothing due; the Wi-Fi renewal asked for fails.
        userDisabledNothingDue()
        server.answer = {
            if (it.path == "wifi/profile") FakeEstServer.profile(radiusProfile) else FakeEstServer.Answer(503, "unavailable\n")
        }
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain(renewWifi = true, byUser = true))
        assertNull(store.load()!!.problem)
        // The background checks run again (nothing is due for them).
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
    }

    /** A disabled account whose previous device credential still has to be retired, with nothing due. */
    private fun userDisabledWithPreviousCredential() {
        val state = store.load()!!
        val current = TestPki.leaf(
            server.deviceCa, "alice", keys.keyPair(state.deviceAlias),
            notBefore = Date(now - day), notAfter = Date(now + 365 * day),
        )
        store.save(state.copy(
            deviceChain = listOf(current, server.deviceCa.cert),
            previousDeviceAlias = keys.create(),
            confirmPending = false,
            connectedAfterInstall = false,
            problem = Problem.USER_DISABLED,
        ))
    }

    @Test
    fun aConfirmationWithoutAProfileProvesTheAccountIsEnabled() {
        userDisabledWithPreviousCredential()
        // The profile's 404 comes before authentication and proves nothing;
        // the server authenticated the confirmation that retires the old
        // credential, so the account is enabled.
        server.answer = { if (it.path == "wifi/profile") FakeEstServer.Answer(404) else FakeEstServer.Answer(204) }
        assertEquals(Enroller.Outcome.OK, enroller.maintain(byUser = true))
        // The account check's 404, then the retirement's own, then the confirmation.
        assertEquals(listOf("wifi/profile", "wifi/profile", "wifi/confirm"), server.requests.map { it.path })
        val state = store.load()!!
        assertNull(state.problem)
        assertNull(state.previousDeviceAlias)
    }

    @Test
    fun aRenewedCredentialClearsADisabledAccountEvenWhenRetiringFails() {
        store.save(store.load()!!.copy(problem = Problem.USER_DISABLED))
        server.answer = {
            when (it.path) {
                "wifi/profile" -> FakeEstServer.Answer(404)
                "device/simplereenroll" -> FakeEstServer.issue(it, server.deviceCa, "alice", notAfter = Date(now + 365 * day))
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
        // The renewal was stored; retiring the old credential then failed
        // on the confirmation after the profile's 404.
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain(byUser = true))
        assertEquals(
            listOf("wifi/profile", "device/simplereenroll", "wifi/profile", "wifi/confirm"),
            server.requests.map { it.path },
        )
        val state = store.load()!!
        assertNull(state.problem)
        assertEquals(keys.created.last().public, state.deviceChain[0].publicKey)
        assertNotNull(state.previousDeviceAlias)
    }

    @Test
    fun disabledDeviceNeedsSetup() {
        for (reason in listOf("device_disabled", "credential_reuse", null)) {
            store.save(store.load()!!.copy(problem = null))
            if (reason == null) answer(403) else answer(403, "Enroll-Error" to reason)
            assertEquals(reason, Enroller.Outcome.STOPPED, enroller.maintain())
            assertEquals(reason, Problem.DISABLED, store.load()!!.problem)
            val before = server.requests.size
            assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(byUser = true))
            assertEquals(before, server.requests.size)
        }
    }

    @Test
    fun unknownCredentialNeedsSetup() {
        answer(401, "Enroll-Error" to "unknown_cert")
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(Problem.NEEDS_SETUP, store.load()!!.problem)
    }

    @Test
    fun malformedReasonIsIgnored() {
        answer(403, "Enroll-Error" to "User Disabled!")
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain())
        assertEquals(Problem.DISABLED, store.load()!!.problem)
    }

    @Test
    fun supersededConnectionReconnectsWithTheCurrentCredential() {
        server.answer = {
            if (server.requests.size == 1) {
                FakeEstServer.Answer(401, "replaced\n", mapOf("Enroll-Error" to "credential_superseded"))
            } else {
                FakeEstServer.Answer(503, "unavailable\n")
            }
        }
        // Retried at once; the retry's failure decides what happens next.
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("device/simplereenroll", "device/simplereenroll"), server.requests.map { it.path })
        server.requests.forEach {
            assertEquals(credential, it.clientCertificate)
            assertEquals("close", it.headers["connection"])
        }
        val state = store.load()!!
        assertNull(state.problem)
        assertEquals(setOf(state.deviceAlias), keys.keys.keys)
    }

    @Test
    fun renewalAfterASupersededConnection() {
        server.answer = {
            when {
                server.requests.size == 1 -> FakeEstServer.Answer(401, "replaced\n", mapOf("Enroll-Error" to "credential_superseded"))
                it.path == "device/simplereenroll" -> FakeEstServer.issue(it, server.deviceCa, "alice", notAfter = Date(now + 365 * day))
                it.path == "wifi/profile" -> FakeEstServer.profile(radiusProfile)
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        // The renewal again, then the new credential's first request retires the old one.
        assertEquals(listOf("device/simplereenroll", "device/simplereenroll", "wifi/profile"), server.requests.map { it.path })
        val state = store.load()!!
        assertEquals(keys.created.last().public, state.deviceChain[0].publicKey)
        assertEquals(listOf(credential, credential, state.deviceChain[0]), server.requests.map { it.clientCertificate })
        assertNull(state.previousDeviceAlias)
        assertEquals(setOf(state.deviceAlias), keys.keys.keys)
        assertNull(state.problem)
        assertNull(state.lastError)
        assertTrue(wifi.installs.isEmpty())
    }

    @Test
    fun supersededAgainIsRetriedLater() {
        answer(401, "Enroll-Error" to "credential_superseded")
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(2, server.requests.size)
        assertNull(store.load()!!.problem)
    }

    @Test
    fun failedRenewalIsRepeatedWithTheSameCredential() {
        answer(500)
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("device/simplereenroll", "device/simplereenroll"), server.requests.map { it.path })
        server.requests.forEach { assertEquals(credential, it.clientCertificate) }
        // A new key each time, attested for the credential still in use.
        keys.challenges.takeLast(2).forEach { assertArrayEquals(sha256(credential.encoded), it) }
        val state = store.load()!!
        assertEquals(credential, state.deviceChain[0])
        assertNull(state.previousDeviceAlias)
        assertEquals(setOf(state.deviceAlias), keys.keys.keys)
    }

    /**
     * A Wi-Fi certificate waiting for confirmation, connected with since it
     * was installed, and a device credential that isn't due, so the check
     * starts with `wifi/confirm` and goes on to Wi-Fi only.
     */
    private fun pendingConfirmation(wifiNotAfter: Long) {
        val state = store.load()!!
        val ca = server.deviceCa
        val current = TestPki.leaf(
            ca, "alice", keys.keyPair(state.deviceAlias),
            notBefore = Date(now - day), notAfter = Date(now + 365 * day),
        )
        val wifiCert = TestPki.leaf(wifiCa, "alice", notBefore = Date(now - 70 * day), notAfter = Date(wifiNotAfter))
        store.save(state.copy(
            deviceChain = listOf(current, ca.cert), wifiChain = listOf(wifiCert, wifiCa.cert),
            confirmPending = true, connectedAfterInstall = true,
        ))
    }

    private fun refuseConfirmation(reason: String) {
        server.answer = {
            if (it.path == "wifi/confirm") {
                FakeEstServer.Answer(400, "refused\n", mapOf("Enroll-Error" to reason))
            } else {
                FakeEstServer.Answer(503, "unavailable\n")
            }
        }
    }

    @Test
    fun refusedConfirmationRenewsWifi() {
        // Confirmed too late: the certificate expired before the phone got to it.
        pendingConfirmation(wifiNotAfter = now - day)
        refuseConfirmation("expired_serial")
        // Not retried on its own: the Wi-Fi renewal follows at once, and its
        // failure decides what happens next.
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("wifi/confirm", "wifi/profile"), server.requests.map { it.path })
        assertNull(store.load()!!.problem)

        // Until a new certificate is installed, every check renews again.
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("wifi/confirm", "wifi/profile"), server.requests.drop(2).map { it.path })
    }

    @Test
    fun refusedConfirmationRenewsWifiThatIsNotDue() {
        pendingConfirmation(wifiNotAfter = now + 50 * day)
        refuseConfirmation("revoked_serial")
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("wifi/confirm", "wifi/profile"), server.requests.map { it.path })
    }

    @Test
    fun otherConfirmationErrorsDoNotRenewWifi() {
        pendingConfirmation(wifiNotAfter = now + 50 * day)
        for (reason in listOf("bad_request", null)) {
            server.requests.clear()
            if (reason == null) answer(400) else answer(400, "Enroll-Error" to reason)
            assertEquals(reason, Enroller.Outcome.LATER, enroller.maintain())
            assertEquals(reason, listOf("wifi/confirm"), server.requests.map { it.path })
            val state = store.load()!!
            assertTrue(reason, state.confirmPending && state.connectedAfterInstall)
        }
    }

    /** A device credential that isn't due and a Wi-Fi certificate that is; the server issues a new one. */
    private fun wifiDue() {
        pendingConfirmation(wifiNotAfter = now + 5 * day)
        store.save(store.load()!!.copy(confirmPending = false, connectedAfterInstall = false))
        val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))
        server.answer = {
            when (it.path) {
                "wifi/profile" -> FakeEstServer.profile(profile)
                "wifi/simpleenroll" -> FakeEstServer.issue(it, wifiCa, "alice")
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
    }

    @Test
    fun malformedProfileIsRetried() {
        wifiDue()
        for (answer in listOf(
            FakeEstServer.Answer(200, "<html>Proxy error</html>", mapOf("Content-Type" to "text/html")),
            FakeEstServer.Answer(204),
            FakeEstServer.Answer(200, "{\"ssid\":null}", mapOf("Content-Type" to "application/json")),
            FakeEstServer.Answer(200, "{truncated", mapOf("Content-Type" to "application/json")),
        )) {
            server.requests.clear()
            server.answer = { answer }
            assertEquals(String(answer.body), Enroller.Outcome.RETRY, enroller.maintain())
            // Nothing requested before the profile is known.
            assertEquals(String(answer.body), listOf("wifi/profile"), server.requests.map { it.path })
            val state = store.load()!!
            assertTrue(String(answer.body), state.lastErrorAt == now && state.lastError != null)
            store.save(state.copy(lastError = null, lastErrorAt = 0))
        }
        assertTrue(wifi.installs.isEmpty())
    }

    @Test
    fun unusableWifiCertificatesAreNotInstalled() {
        val root = TestPki.root("Wi-Fi Root")
        val intermediate = TestPki.intermediate(root, "Wi-Fi Issuing CA")
        val impostor = TestPki.root("Wi-Fi Root")
        for ((label, issue) in listOf<Pair<String, (FakeEstServer.Request) -> FakeEstServer.Answer>>(
            "expired" to { FakeEstServer.issue(it, wifiCa, "alice", Date(now - 2 * day), Date(now - 1000)) },
            "no valid period" to { FakeEstServer.issue(it, wifiCa, "alice", Date(now), Date(now - day)) },
            "expired intermediate" to {
                val expired = TestPki.intermediate(
                    wifiCa, "Expired Wi-Fi CA",
                    notBefore = Date(now - 10 * day), notAfter = Date(now - day),
                )
                FakeEstServer.issue(it, expired, "alice", moreChain = listOf(wifiCa.cert))
            },
            "bad upper link" to { FakeEstServer.issue(it, intermediate, "alice", moreChain = listOf(impostor.cert)) },
            "another key" to { FakeEstServer.certificates(listOf(TestPki.leaf(wifiCa, "alice"), wifiCa.cert)) },
            "CA certificate" to {
                val ca = TestPki.intermediate(wifiCa, "alice", java.security.KeyPair(FakeEstServer.csrKey(it), null))
                FakeEstServer.certificates(listOf(ca.cert, wifiCa.cert))
            },
            "not a CA in the chain" to {
                val keys = TestPki.keyPair()
                val notCa = TestPki.Issuer(TestPki.leaf(wifiCa, "Not a CA", keys), keys)
                FakeEstServer.issue(it, notCa, "alice", moreChain = listOf(wifiCa.cert))
            },
            "no common name" to { FakeEstServer.issue(it, wifiCa, "") },
        )) {
            wifiDue()
            val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))
            server.answer = {
                when (it.path) {
                    "wifi/profile" -> FakeEstServer.profile(profile)
                    "wifi/simpleenroll" -> issue(it)
                    else -> FakeEstServer.Answer(503, "unavailable\n")
                }
            }
            val before = store.load()!!.wifiChain
            assertEquals(label, Enroller.Outcome.RETRY, enroller.maintain())
            assertTrue(label, wifi.installs.isEmpty())
            assertEquals(label, before, store.load()!!.wifiChain)
        }
    }

    @Test
    fun expiredDeviceCredentialIsNotStored() {
        server.answer = {
            if (it.path == "device/simplereenroll") {
                FakeEstServer.issue(it, server.deviceCa, "alice", Date(now - 2 * day), Date(now - 1000))
            } else {
                FakeEstServer.Answer(503, "unavailable\n")
            }
        }
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        val state = store.load()!!
        assertEquals(credential, state.deviceChain[0])
        assertNull(state.problem)
        assertNull(state.previousDeviceAlias)
        assertEquals(setOf(state.deviceAlias), keys.keys.keys)
        assertTrue(state.lastError!!.contains("expired"))
    }

    @Test
    fun failedInstallWaitsForTheDailyCheck() {
        wifiDue()
        val before = store.load()!!
        wifi.installFailure = IllegalStateException("addNetworkSuggestions: ERROR_INTERNAL")
        assertEquals(Enroller.Outcome.LATER, enroller.maintain(renewWifi = true, byUser = true))
        assertEquals(listOf("wifi/profile", "wifi/simpleenroll"), server.requests.map { it.path })
        val state = store.load()!!
        assertEquals(before.wifiChain, state.wifiChain)
        assertNull(state.problem)
        assertTrue(state.lastError!!.contains("ERROR_INTERNAL"))
    }

    @Test
    fun disallowedWifiRequestsNoCertificate() {
        wifiDue()
        wifi.notAllowed = WifiInstallException("The app may not change Wi-Fi networks.")
        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        assertTrue(server.requests.isEmpty())
        assertTrue(store.load()!!.lastError!!.contains("may not change Wi-Fi"))

        wifi.notAllowed = null
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(1, wifi.installs.size)
    }

    /** Enrolled with neither credential due, a stored profile, and a server ready to issue Wi-Fi certificates. */
    private fun wifiNotDue(confirmPending: Boolean = false) {
        pendingConfirmation(wifiNotAfter = now + 50 * day)
        store.save(store.load()!!.copy(
            profile = radiusProfile,
            confirmPending = confirmPending,
            connectedAfterInstall = false,
        ))
        server.answer = {
            when (it.path) {
                "wifi/profile" -> FakeEstServer.profile(radiusProfile)
                "wifi/simpleenroll" -> FakeEstServer.issue(it, wifiCa, "alice")
                else -> FakeEstServer.Answer(503, "unavailable\n")
            }
        }
    }

    @Test
    fun missingSuggestionReinstallsOnceWhenConfirmed() {
        wifiNotDue(confirmPending = false)
        wifi.installed = false

        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(listOf("wifi/profile", "wifi/simpleenroll"), server.requests.map { it.path })
        assertEquals(1, wifi.installs.size)
        assertTrue(wifi.installed)
        assertTrue(store.load()!!.confirmPending)

        // Removed again before the new certificate is confirmed: don't request another.
        wifi.installed = false
        server.requests.clear()
        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        assertTrue(server.requests.isEmpty())
        assertEquals(1, wifi.installs.size)
        assertTrue(store.load()!!.lastError!!.contains("isn't confirmed"))
    }

    @Test
    fun missingSuggestionWithUnconfirmedCertificateRequestsNothing() {
        wifiNotDue(confirmPending = true)
        wifi.installed = false

        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        assertTrue(server.requests.isEmpty())
        assertTrue(wifi.installs.isEmpty())
        assertTrue(store.load()!!.lastError!!.contains("isn't confirmed"))
    }

    @Test
    fun missingSuggestionWithWifiControlOffRequestsNothing() {
        wifiNotDue(confirmPending = false)
        wifi.installed = false
        wifi.notAllowed = WifiInstallException("The app may not change Wi-Fi networks.")

        assertEquals(Enroller.Outcome.LATER, enroller.maintain())
        assertTrue(server.requests.isEmpty())
        assertTrue(wifi.installs.isEmpty())
        assertTrue(store.load()!!.lastError!!.contains("may not change Wi-Fi"))

        wifi.notAllowed = null
        assertEquals(Enroller.Outcome.OK, enroller.maintain())
        assertEquals(listOf("wifi/profile", "wifi/simpleenroll"), server.requests.map { it.path })
        assertEquals(1, wifi.installs.size)
    }

    @Test
    fun failedConfirmationIsRetried() {
        pendingConfirmation(wifiNotAfter = now + 50 * day)
        answer(503)
        assertEquals(Enroller.Outcome.RETRY, enroller.maintain())
        assertEquals(listOf("wifi/confirm"), server.requests.map { it.path })
        val state = store.load()!!
        assertTrue(state.confirmPending && state.connectedAfterInstall)
    }

    @Test
    fun expiredCredentialNeedsSetupWithoutAsking() {
        answer(500)
        now = credential.notAfter.time
        assertEquals(Enroller.Outcome.STOPPED, enroller.maintain(renewWifi = true, byUser = true))
        assertTrue(server.requests.isEmpty())
        val state = store.load()!!
        assertEquals(Problem.NEEDS_SETUP, state.problem)
        assertTrue(state.lastError!!.contains("expired"))
        // No key was made for a renewal that couldn't work.
        assertEquals(1, keys.created.size)
        assertTrue(Notifier.attentionText(state, now)!!.contains("expired"))
    }

    @Test
    fun setupDoesNotOfferTheCurrentCredential() {
        answer(400, "Enroll-Error" to "bad_request")
        val link = SetupUri.parse(
            "eapenroll://setup?v=1&url=${server.url}&ca=${server.caFingerprint}&code=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        )
        val e = runCatching { enroller.setup(link) }.exceptionOrNull() as EstException
        val request = server.requests.single()
        assertEquals("device/simpleenroll", request.path)
        assertNull(request.clientCertificate)
        assertEquals("close", request.headers["connection"])
        assertEquals("The setup link wasn't used up and can be tried again.", Enroller.setupLinkAdvice(e))
        // The current enrollment is untouched.
        assertEquals(credential, store.load()!!.deviceChain[0])
    }

    @Test
    fun caCertificatesWithoutTheCredential() {
        answer(503)
        val client = EstClient(
            server.url, server.caFingerprint,
            ClientCredential(keys.keyPair(store.load()!!.deviceAlias).private, listOf(credential)),
            sessionTickets = NoSessionTicketRefuser,
        )
        runCatching { client.wifiCaCertificates() }
        runCatching { client.wifiProfile() }
        assertEquals(listOf("wifi/cacerts", "wifi/profile"), server.requests.map { it.path })
        assertNull(server.requests[0].clientCertificate)
        assertEquals(credential, server.requests[1].clientCertificate)
    }

    @Test
    fun closedClientSendsNothing() {
        answer(503)
        val client = EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser)
        client.close()
        assertThrows(IllegalStateException::class.java) { client.wifiProfile() }
        assertTrue(server.requests.isEmpty())
    }

    @Test
    fun setupAttestsTheCode() {
        store.save(null)
        answer(400, "Enroll-Error" to "bad_attestation")
        val code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val link = SetupUri.parse("eapenroll://setup?v=1&url=${server.url}&ca=${server.caFingerprint}&code=$code")
        val e = runCatching { enroller.setup(link) }.exceptionOrNull() as EstException
        assertEquals("bad_attestation", e.reason)
        val request = server.requests.single()
        assertEquals("Bearer $code", request.headers["authorization"])
        assertNotNull(request.headers["key-attestation"])
        assertArrayEquals(sha256(code.toByteArray()), keys.challenges.last())
        // The key made for the refused setup is deleted; the one from @Before stays.
        assertEquals(1, keys.keys.size)
        assertNull(store.load())
    }
}

class AttestationHeaderTest {
    @Test
    fun concatenatedDerInOneLine() {
        val a = ByteArray(100) { 1 }
        val b = ByteArray(200) { 2 }
        val header = EstClient.attestationHeader(listOf(a, b))
        assertFalse(header.contains('\n') || header.contains('\r'))
        assertArrayEquals(a + b, Base64.getDecoder().decode(header))
    }

    @Test
    fun errorMessagesNameTheReason() {
        val e = EstException(403, "key attestation refused", reason = "attestation_refused")
        assertEquals("HTTP 403 (attestation_refused): key attestation refused", e.message)
        assertTrue(Errors.describe(e).contains("refused this phone's key attestation"))
        assertTrue(Errors.describe(EstException(429, "too many requests", 90)).contains("wait 2 minute"))
        // Never a negative or overflowing hint; the server's own waits are
        // positive and capped when they are read and stored.
        assertFalse(Errors.describe(EstException(429, "too many requests", -120)).contains("-1 minute"))
        assertTrue(Errors.describe(EstException(429, "too many requests", Long.MAX_VALUE)).contains("wait 1440 minute"))
        assertEquals("EstException: HTTP 500: internal error", Errors.describe(EstException(500, "internal error")))
        assertTrue(Errors.describe(java.net.SocketTimeoutException("connect timed out")).contains("Nearby devices"))
    }
}

class SetupLinkAdviceTest {
    private fun advice(status: Int, reason: String? = null) = Enroller.setupLinkAdvice(EstException(status, "x", reason = reason))

    @Test
    fun followsTheServersOrderOfChecks() {
        for (reason in listOf("bad_code", "code_used", "code_expired")) {
            assertTrue(reason, advice(401, reason)!!.contains("a new one is needed"))
        }
        assertTrue(advice(400, "bad_attestation")!!.contains("wasn't used up"))
        assertTrue(advice(413, "body_too_large")!!.contains("wasn't used up"))
        assertTrue(advice(403, "attestation_refused")!!.contains("wasn't used up"))
        assertTrue(advice(502, "attestation_status_unavailable")!!.contains("wasn't used up"))
        assertTrue(advice(403, "user_disabled")!!.contains("used up; a new one"))
        assertTrue(advice(429, "too_many_certificates")!!.contains("used up; a new one"))
        assertTrue(advice(502, "openbao_error")!!.contains("may have been used up"))
        assertTrue(advice(500)!!.contains("may have been used up"))
        assertNull(Enroller.setupLinkAdvice(java.io.IOException("network")))
    }
}

class ManualWifiRenewalTest {
    private val ca = TestPki.root("Test CA")
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()
    private val wifi = TestPki.leaf(ca, "alice", notBefore = Date(now - day), notAfter = Date(now + 59 * day))
    private val state = EnrollmentState(
        "https://enroll.example.org", "ab".repeat(32), "device-1", listOf(TestPki.leaf(ca, "alice")),
        wifiChain = listOf(wifi), confirmPending = true,
    )

    @Test
    fun refusedWhileUnconfirmed() {
        assertNotNull(Enroller.manualWifiRenewalRefusal(state, now))
    }

    @Test
    fun refusedWhileTheUserIsDisabled() {
        // Retried by the user, so a request goes out once the account is enabled again.
        assertNotNull(Enroller.manualWifiRenewalRefusal(state.copy(problem = Problem.USER_DISABLED), now))
    }

    @Test
    fun allowedOtherwise() {
        assertNull(Enroller.manualWifiRenewalRefusal(null, now))
        assertNull(Enroller.manualWifiRenewalRefusal(state.copy(wifiChain = null), now))
        assertNull(Enroller.manualWifiRenewalRefusal(state.copy(confirmPending = false), now))
        // Connected with it: the check confirms it before renewing.
        assertNull(Enroller.manualWifiRenewalRefusal(state.copy(connectedAfterInstall = true), now))
        // Due anyway.
        assertNull(Enroller.manualWifiRenewalRefusal(state, now + 45 * day))
    }
}
