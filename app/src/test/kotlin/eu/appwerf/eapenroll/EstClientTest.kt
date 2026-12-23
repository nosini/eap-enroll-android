package eu.appwerf.eapenroll

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the client accepts from the server, against a local server. */
class EstClientTest {
    private val server = FakeEstServer()
    private val keys = MemoryKeys()
    private val alias = keys.create()
    private val credential = TestPki.leaf(server.deviceCa, "alice", keys.keyPair(alias))
    private val code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    @After
    fun stop() = server.close()

    private fun client() = EstClient(
        server.url, server.caFingerprint, ClientCredential(keys.keyPair(alias).private, listOf(credential)),
        sessionTickets = NoSessionTicketRefuser,
    )

    private fun enrollDevice(client: EstClient) =
        client.enrollDevice(code, Csr.create(keys.keyPair(alias), "eap-enroll"), keys.attestation(alias))

    @Test
    fun redirectsAreNotFollowed() {
        server.answer = {
            FakeEstServer.Answer(302, "", mapOf("Location" to "${server.url}/.well-known/est/elsewhere"))
        }
        for ((label, request) in listOf<Pair<String, (EstClient) -> Unit>>(
            "wifi/profile" to { it.wifiProfile() },
            // The one-time code mustn't go anywhere else.
            "device/simpleenroll" to { enrollDevice(it) },
        )) {
            server.requests.clear()
            val e = assertThrows(label, EstException::class.java) { request(client()) }
            assertEquals(label, 302, e.status)
            assertEquals(label, listOf(label), server.requests.map { it.path })
        }
    }

    @Test
    fun largeAnswersAreRefused() {
        val issuer = TestPki.root("Device CA")
        server.answer = {
            val certificates = FakeEstServer.issue(it, issuer, "alice")
            // Base64 with line breaks is allowed; this is just too much of it.
            FakeEstServer.Answer(200, certificates.body + "\r\n".repeat(140 * 1024).toByteArray(), certificates.headers)
        }
        val e = assertThrows(IOException::class.java) { enrollDevice(client()) }
        assertTrue(e.message, e.message!!.contains("larger than 256 KiB"))

        server.answer = {
            FakeEstServer.Answer(200, "{\"x\":\"${"x".repeat(300 * 1024)}\"}", mapOf("Content-Type" to "application/json"))
        }
        assertThrows(IOException::class.java) { client().wifiProfile() }
    }

    @Test
    fun certificatesOnlyAsPkcs7() {
        val issuer = TestPki.root("Wi-Fi CA")
        for (type in listOf("text/plain", "application/pkcs7", "application/json")) {
            server.answer = {
                val certificates = FakeEstServer.certificates(listOf(issuer.cert))
                FakeEstServer.Answer(200, certificates.body, mapOf("Content-Type" to type))
            }
            val e = assertThrows(type, IOException::class.java) { client().wifiCaCertificates() }
            assertTrue(type, e.message!!.contains("Unexpected response type"))
        }
        server.answer = { FakeEstServer.certificates(listOf(issuer.cert)) }
        assertEquals(listOf(issuer.cert), client().wifiCaCertificates())
    }
}

/**
 * HTTP framing that the JDK's HttpsServer doesn't produce: chunked bodies,
 * bodies read to EOF, interim responses and oversized headers, plus the
 * proxy handshake and the Host header.
 */
class EstHttpTest {
    private val profile = WifiProfile("Example Net", "radius.example.org", listOf(TestPki.root("RADIUS CA").cert))
    private val json = Profiles.toJson(profile).toString()

    private fun answer(body: String, headers: String = "", status: String = "200 OK"): String =
        "HTTP/1.1 $status\r\nContent-Type: application/json\r\n$headers\r\n$body"

    @Test
    fun decodesChunkedBodies() {
        RawTlsServer { connection ->
            connection.readRequest()
            val first = json.substring(0, 10)
            val second = json.substring(10)
            connection.write(
                answer(
                    "${Integer.toHexString(first.length)};ext=1\r\n$first\r\n" +
                        "${Integer.toHexString(second.length)}\r\n$second\r\n" +
                        "0\r\nX-Trailer: yes\r\n\r\n",
                    "Transfer-Encoding: chunked\r\n",
                ),
            )
        }.use { server ->
            assertEquals(profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
            assertTrue(server.requests.single().startsWith("GET /.well-known/est/wifi/profile HTTP/1.1\r\n"))
        }
    }

    @Test
    fun readsContentLengthAndBodiesToEof() {
        for (headers in listOf(
            "Content-Length: ${json.toByteArray().size}\r\n",
            "Content-Length: ${json.toByteArray().size}\r\nContent-Length: ${json.toByteArray().size}\r\n",
            "",
        )) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(answer(json, headers))
            }.use { server ->
                assertEquals(headers, profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
            }
        }
    }

    @Test
    fun severalRequestsOnOneConnection() {
        FakeEstServer().use { server ->
            var close = false
            server.answer = {
                FakeEstServer.Answer(200, it.path, if (close) mapOf("Connection" to "close") else emptyMap())
            }
            val context = EstTls.context(server.caFingerprint, null)
            val http = EstHttp(server.url, EstTls.socketFactory(context, NoSessionTicketRefuser))
            http.connect<Unit> { connection ->
                val first = connection.request("POST", "first", null, null, null, last = false)
                assertEquals("first", String(first.body))
                assertTrue(connection.reusable)
                val second = connection.request("GET", "second", null, null, null)
                assertEquals("second", String(second.body))
                // The client asked to close it, so it never reconnects.
                assertThrows(IOException::class.java) { connection.request("GET", "third", null, null, null) }
            }
            assertEquals(listOf("first", "second"), server.requests.map { it.path })
            assertEquals(1, server.requests.map { it.clientPort }.distinct().size)

            // The server closes it.
            close = true
            http.connect<Unit> { connection ->
                connection.request("POST", "first", null, null, null, last = false)
                assertFalse(connection.reusable)
            }
        }
    }

    @Test
    fun anAmbiguousLengthEndsTheConnection() {
        for ((headers, reusable) in listOf(
            "Transfer-Encoding: chunked\r\n" to true,
            "Transfer-Encoding: chunked\r\nContent-Length: 11\r\n" to false,
        )) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(answer("1\r\nx\r\n0\r\n\r\n", headers))
            }.use { server ->
                val context = EstTls.context(server.caFingerprint, null)
                EstHttp(server.url, EstTls.socketFactory(context, NoSessionTicketRefuser)).connect<Unit> { connection ->
                    val response = connection.request("GET", "x", null, null, null, last = false)
                    assertEquals(headers, "x", String(response.body))
                    assertEquals(headers, reusable, connection.reusable)
                }
            }
        }
    }

    @Test
    fun refusesBadContentLengths() {
        for (headers in listOf(
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: nope\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: 99999999999999999999999\r\n",
        )) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(answer(json, headers))
            }.use { server ->
                val e = assertThrows(headers, IOException::class.java) {
                    EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
                }
                assertTrue(headers, e.message!!.contains("Content-Length"))
            }
        }
    }

    @Test
    fun refusesUnsupportedTransferEncodings() {
        for (encoding in listOf("gzip", "chunked, gzip", "gzip, chunked", "chunked, chunked", "chunkedd")) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(answer(json, "Transfer-Encoding: $encoding\r\n"))
            }.use { server ->
                val e = assertThrows(encoding, IOException::class.java) {
                    EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
                }
                assertTrue(encoding, e.message!!.contains("Transfer-Encoding"))
            }
        }
        // Two Transfer-Encoding lines combine to "gzip, chunked".
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json, "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"))
        }.use { server ->
            assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
            }
        }
    }

    @Test
    fun acceptsTransferEncodingChunkedInAnyCase() {
        RawTlsServer { connection ->
            connection.readRequest()
            val first = json.substring(0, 10)
            val second = json.substring(10)
            connection.write(
                answer(
                    "${Integer.toHexString(first.length)}\r\n$first\r\n" +
                        "${Integer.toHexString(second.length)}\r\n$second\r\n0\r\n\r\n",
                    "Transfer-Encoding: Chunked\r\n",
                ),
            )
        }.use { server ->
            assertEquals(profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
        }
    }

    @Test
    fun refusesBadChunkSizes() {
        val first = json.substring(0, 10)
        val second = json.substring(10)
        for (size in listOf("+a", "-a", "zz", "fffffffffffffffff")) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(
                    answer(
                        "$size\r\n$first\r\n${Integer.toHexString(second.length)}\r\n$second\r\n0\r\n\r\n",
                        "Transfer-Encoding: chunked\r\n",
                    ),
                )
            }.use { server ->
                val e = assertThrows(size, IOException::class.java) {
                    EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
                }
                assertTrue(size, e.message!!.contains("Bad chunk size"))
            }
        }
    }

    @Test
    fun errorMessagesSanitizeTheServerText() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write("GAR\u0001BAGE\u0085 ${"x".repeat(300)}\r\n\r\n")
        }.use { server ->
            val e = assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
            }
            val prefix = "Bad HTTP status line: "
            assertTrue(e.message!!, e.message!!.startsWith(prefix))
            assertTrue(e.message!!, e.message!!.contains("GAR\uFFFDBAGE\uFFFD"))
            assertTrue(e.message!!, (e.message!!.length - prefix.length) <= 200)
            assertTrue(e.message!!, e.message!!.none { it.code < 0x20 || it.code == 0x7F || it.code in 0x80..0x9F })
        }
    }

    @Test
    fun unexpectedResponseTypesAreSanitized() {
        val type = "text/plain\u0001\u0085 ${"x".repeat(300)}"
        fun assertSanitized(message: String) {
            assertTrue(message, message.contains("Unexpected response type"))
            assertTrue(message, message.contains("\uFFFD"))
            assertTrue(message, message.none { it.code < 0x20 || it.code == 0x7F || it.code in 0x80..0x9F })
            assertTrue(message, message.length < 300)
        }
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write("HTTP/1.1 200 OK\r\nContent-Type: $type\r\n\r\n{}")
        }.use { server ->
            val e = assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
            }
            assertSanitized(e.message!!)
        }
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write("HTTP/1.1 200 OK\r\nContent-Type: $type\r\n\r\n{}")
        }.use { server ->
            val e = assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser)
                    .wifiCaCertificates()
            }
            assertSanitized(e.message!!)
        }
    }

    @Test
    fun refusesARequestWhoseClientCertificateWasNotTaken() {
        // RawTlsServer never asks for a client certificate, so an
        // authenticated request must fail after the handshake and write
        // nothing at all.
        val written = Collections.synchronizedList(ArrayList<Int>())
        val read = CountDownLatch(1)
        RawTlsServer { connection ->
            try {
                connection.input.read().let { if (it >= 0) written += it }
            } catch (_: IOException) {
            } finally {
                read.countDown()
            }
        }.use { server ->
            val keys = TestPki.keyPair()
            val credential = TestPki.leaf(TestPki.root("Device CA"), "alice", keys)
            val client = EstClient(
                server.url, server.caFingerprint,
                ClientCredential(keys.private, listOf(credential)),
                sessionTickets = NoSessionTicketRefuser,
            )
            val e = assertThrows(IOException::class.java) { client.wifiProfile() }
            assertTrue(e.message!!, e.message!!.contains("didn't ask for the client certificate"))
            assertTrue("server finished reading", read.await(5, TimeUnit.SECONDS))
            assertTrue("client wrote ${written.size} bytes", written.isEmpty())
        }
    }

    @Test
    fun clientRefusesSessionTickets() {
        val refused = Collections.synchronizedList(ArrayList<SSLSocket>())
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json))
        }.use { server ->
            val client = EstClient(
                server.url, server.caFingerprint,
                sessionTickets = SessionTicketRefuser { refused += it },
            )
            assertEquals(profile, client.wifiProfile())
            assertEquals(1, refused.size)
        }
    }

    @Test
    fun refusesSwitchingProtocols() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
        }.use { server ->
            val e = assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
            }
            assertTrue(e.message!!, e.message!!.contains("101"))
        }
    }

    @Test
    fun stopsAfterTenInterimResponses() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write("HTTP/1.1 100 Continue\r\n\r\n".repeat(11) + answer(json))
        }.use { server ->
            val e = assertThrows(IOException::class.java) {
                EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile()
            }
            assertTrue(e.message!!, e.message!!.contains("interim"))
        }
    }

    @Test
    fun skipsInterimResponsesAndSendsNoBodyOn204() {
        RawTlsServer { connection ->
            val request = connection.readRequest()
            if (request.startsWith("GET ")) {
                connection.write("HTTP/1.1 100 Continue\r\nX-Interim: yes\r\n\r\n" + answer(json))
            } else {
                connection.write("HTTP/1.1 204 No Content\r\n\r\n")
            }
        }.use { server ->
            val client = EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser)
            assertEquals(profile, client.wifiProfile())
            client.confirmWifi(java.math.BigInteger.ONE)
        }
    }

    @Test
    fun refusesOversizedHeaderSections() {
        RawTlsServer { connection ->
            connection.readRequest()
            val headers = buildString {
                repeat(70) { append("X-Padding-$it: ${"x".repeat(1000)}\r\n") }
            }
            connection.write("HTTP/1.1 200 OK\r\n$headers\r\n")
        }.use { server ->
            assertThrows(IOException::class.java) { EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile() }
        }
    }

    @Test
    fun refusesLineBreaksInHeaderValues() {
        RawTlsServer { connection -> runCatching { connection.readRequest() } }.use { server ->
            val context = EstTls.context(server.caFingerprint, null)
            assertThrows(IllegalArgumentException::class.java) {
                EstHttp(server.url, EstTls.socketFactory(context, NoSessionTicketRefuser)).request(
                    "GET", "wifi/profile", null, null, null,
                    headers = mapOf("X-Bad" to "value\r\nInjected: yes"),
                )
            }
        }
    }

    @Test
    fun hostHeaderCarriesANonDefaultPort() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json))
        }.use { server ->
            assertEquals(profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
            val request = server.requests.single()
            assertTrue(request, request.contains("\r\nHost: localhost:${server.port}\r\n"))
        }
    }

    @Test
    fun triesEveryAddressOfTheServer() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json))
        }.use { server ->
            val context = EstTls.context(server.caFingerprint, null)
            // Nothing listens on the first address; the second one is the server.
            val http = EstHttp(server.url, EstTls.socketFactory(context, NoSessionTicketRefuser), resolve = { host ->
                assertEquals("localhost", host)
                arrayOf(InetAddress.getByName("127.0.0.2"), InetAddress.getLoopbackAddress())
            })
            val response = http.request("GET", "wifi/profile", null, null, null)
            assertEquals(200, response.status)
            assertEquals(profile, Profiles.parse(response.body))
        }
    }

    @Test
    fun aFailedTlsHandshakeThrows() {
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { server ->
            Thread {
                runCatching {
                    server.accept().use { socket ->
                        // Not a TLS ServerHello.
                        socket.getOutputStream().apply {
                            write("this is not TLS\r\n\r\n".toByteArray())
                            flush()
                        }
                        socket.getInputStream().read()
                    }
                }
            }.apply { isDaemon = true }.start()
            val context = EstTls.context("ab".repeat(32), null)
            val http = EstHttp("https://localhost:${server.localPort}", EstTls.socketFactory(context, NoSessionTicketRefuser))
            assertThrows(IOException::class.java) {
                http.request("GET", "wifi/profile", null, null, null)
            }
        }
    }

    @Test
    fun connectsThroughASocksProxy() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json))
        }.use { server ->
            SocksProxy(server.port).use { proxy ->
                val original = ProxySelector.getDefault()
                try {
                    ProxySelector.setDefault(object : ProxySelector() {
                        override fun select(uri: URI): List<Proxy> =
                            listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved("127.0.0.1", proxy.port)))

                        override fun connectFailed(uri: URI, address: java.net.SocketAddress, failure: IOException) {}
                    })
                    assertEquals(profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
                } finally {
                    ProxySelector.setDefault(original)
                }
                assertEquals(listOf("localhost:${server.port}"), proxy.targets)
            }
        }
    }

    @Test
    fun aDrippingProxyIsCutOffAtTheDeadline() {
        // A proxy answering CONNECT one byte per 200 ms stays well under
        // the 30 s per-read limit, but must run out of the 1 s total.
        val answer = "HTTP/1.1 200 Connection established\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { proxy ->
            Thread {
                runCatching {
                    proxy.accept().use { client ->
                        val input = client.getInputStream()
                        while (readLine(input).isNotEmpty()) {}
                        val output = client.getOutputStream()
                        for (byte in answer) {
                            output.write(byte.toInt())
                            output.flush()
                            Thread.sleep(200)
                        }
                    }
                }
            }.apply { isDaemon = true }.start()
            val original = ProxySelector.getDefault()
            try {
                ProxySelector.setDefault(object : ProxySelector() {
                    override fun select(uri: URI): List<Proxy> =
                        listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved("127.0.0.1", proxy.localPort)))

                    override fun connectFailed(uri: URI, address: java.net.SocketAddress, failure: IOException) {}
                })
                val context = EstTls.context("ab".repeat(32), null)
                val http = EstHttp("https://localhost", EstTls.socketFactory(context, NoSessionTicketRefuser), deadlineMs = 1_000)
                val started = System.nanoTime()
                val e = assertThrows(SocketTimeoutException::class.java) {
                    http.request("GET", "wifi/profile", null, null, null)
                }
                val elapsedMs = (System.nanoTime() - started) / 1_000_000
                assertTrue(e.message!!, e.message!!.contains("took too long"))
                assertTrue("dripping proxy held the request for $elapsedMs ms", elapsedMs < 5_000)
            } finally {
                ProxySelector.setDefault(original)
            }
        }
    }

    @Test
    fun aDrippingHandshakeIsCutOffAtTheDeadline() {
        // A server that starts a TLS record and then sends its body one byte
        // per 200 ms: the handshake reads don't go through EstHttp's own
        // streams, so only the watchdog can stop it at the 1 s total.
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { server ->
            Thread {
                runCatching {
                    server.accept().use { client ->
                        val output = client.getOutputStream()
                        // A handshake record header announcing 16 KiB.
                        output.write(byteArrayOf(0x16, 0x03, 0x03, 0x40, 0x00))
                        output.flush()
                        repeat(16 * 1024) {
                            output.write(0)
                            output.flush()
                            Thread.sleep(200)
                        }
                    }
                }
            }.apply { isDaemon = true }.start()
            val context = EstTls.context("ab".repeat(32), null)
            val http = EstHttp(
                "https://localhost:${server.localPort}",
                EstTls.socketFactory(context, NoSessionTicketRefuser),
                deadlineMs = 1_000,
            )
            val started = System.nanoTime()
            val e = assertThrows(SocketTimeoutException::class.java) {
                http.request("GET", "wifi/profile", null, null, null)
            }
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(e.message!!, e.message!!.contains("took too long"))
            assertTrue("dripping handshake held the request for $elapsedMs ms", elapsedMs < 5_000)
        }
    }

    @Test
    fun connectsThroughAnHttpProxy() {
        RawTlsServer { connection ->
            connection.readRequest()
            connection.write(answer(json))
        }.use { server ->
            HttpProxy(server.port).use { proxy ->
                val original = ProxySelector.getDefault()
                try {
                    ProxySelector.setDefault(object : ProxySelector() {
                        override fun select(uri: URI): List<Proxy> =
                            // Unresolved, as Android's ProxySelector gives it, even for an IP literal.
                            listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved("127.0.0.1", proxy.port)))

                        override fun connectFailed(uri: URI, address: java.net.SocketAddress, failure: IOException) {}
                    })
                    assertEquals(profile, EstClient(server.url, server.caFingerprint, sessionTickets = NoSessionTicketRefuser).wifiProfile())
                } finally {
                    ProxySelector.setDefault(original)
                }
                assertEquals(listOf("CONNECT localhost:${server.port} HTTP/1.1"), proxy.connects)
            }
        }
    }
}

/** A TLS server that writes raw HTTP answers. */
private class RawTlsServer(private val handler: (Connection) -> Unit) : AutoCloseable {
    class Connection(
        val input: InputStream,
        private val output: OutputStream,
        private val requests: MutableList<String>,
    ) {
        fun write(text: String) {
            output.write(text.toByteArray(Charsets.ISO_8859_1))
            output.flush()
        }

        fun readRequest(): String {
            val text = StringBuilder()
            while (true) {
                val line = readLine(input)
                text.append(line).append("\r\n")
                if (line.isEmpty()) {
                    val request = text.toString()
                    requests += request
                    return request
                }
            }
        }
    }

    private val root = TestPki.root("Raw Root")
    private val ca = TestPki.intermediate(root, "Raw CA")
    val caFingerprint: String = Hex.encode(sha256(ca.cert.encoded))
    private val server: SSLServerSocket
    val requests: MutableList<String> = Collections.synchronizedList(ArrayList())

    init {
        val keys = TestPki.keyPair()
        val leaf = TestPki.leaf(ca, "localhost", keys, serverAuth = true)
        val password = CharArray(0)
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null)
            setKeyEntry("server", keys.private, password, arrayOf(leaf, ca.cert))
        }
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(store, password) }.keyManagers
        val context = SSLContext.getInstance("TLS").apply { init(managers, null, null) }
        server = context.serverSocketFactory.createServerSocket(
            0, 50, InetAddress.getLoopbackAddress(),
        ) as SSLServerSocket
        server.enabledProtocols = arrayOf("TLSv1.3")
        Thread {
            while (!server.isClosed) {
                try {
                    val client = server.accept() as SSLSocket
                    Thread {
                        client.use {
                            it.startHandshake()
                            handler(Connection(BufferedInputStream(it.inputStream), it.outputStream, requests))
                        }
                    }.start()
                } catch (e: Exception) {
                    if (!server.isClosed) throw e
                }
            }
        }.apply { isDaemon = true }.start()
    }

    val port: Int get() = server.localPort
    val url: String get() = "https://localhost:$port"

    override fun close() = server.close()
}

/** A plain TCP proxy that tunnels CONNECT requests to [targetPort]. */
private class HttpProxy(private val targetPort: Int) : AutoCloseable {
    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val connects: MutableList<String> = Collections.synchronizedList(ArrayList())

    init {
        Thread {
            while (!server.isClosed) {
                try {
                    val client = server.accept()
                    Thread {
                        client.use {
                            val input = client.getInputStream()
                            connects += readLine(input)
                            while (readLine(input).isNotEmpty()) {}
                            client.getOutputStream().apply {
                                write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                                flush()
                            }
                            Socket(InetAddress.getLoopbackAddress(), targetPort).use { target ->
                                val up = copy(client.getInputStream(), target.getOutputStream())
                                val down = copy(target.getInputStream(), client.getOutputStream())
                                up.join()
                                down.join()
                            }
                        }
                    }.start()
                } catch (e: Exception) {
                    if (!server.isClosed) throw e
                }
            }
        }.apply { isDaemon = true }.start()
    }

    val port: Int get() = server.localPort

    override fun close() = server.close()

    private fun copy(input: InputStream, output: OutputStream): Thread = Thread {
        try {
            val buffer = ByteArray(8192)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                output.write(buffer, 0, n)
                output.flush()
            }
        } catch (_: IOException) {
        }
    }.apply { isDaemon = true; start() }
}

/** A minimal SOCKS5 proxy without authentication that tunnels CONNECT requests to [targetPort]. */
private class SocksProxy(private val targetPort: Int) : AutoCloseable {
    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val targets: MutableList<String> = Collections.synchronizedList(ArrayList())

    init {
        Thread {
            try {
                server.accept().use { client ->
                    val input = client.getInputStream()
                    val output = client.getOutputStream()
                    val greeting = ByteArray(2)
                    input.readNBytes(greeting, 0, 2)
                    input.readNBytes(greeting[1].toInt() and 0xff)
                    output.write(byteArrayOf(5, 0))
                    output.flush()
                    val request = ByteArray(4)
                    input.readNBytes(request, 0, 4)
                    val host = when (request[3].toInt()) {
                        1 -> InetAddress.getByAddress(input.readNBytes(4)).hostAddress
                        3 -> String(input.readNBytes(input.read()))
                        else -> InetAddress.getByAddress(input.readNBytes(16)).hostAddress
                    }
                    val port = (input.read() shl 8) or input.read()
                    targets += "$host:$port"
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                    output.flush()
                    Socket(Proxy.NO_PROXY).apply {
                        connect(InetSocketAddress(InetAddress.getLoopbackAddress(), targetPort))
                    }.use { target ->
                        val down = Thread {
                            pump(target.getInputStream(), client.getOutputStream())
                        }.apply { isDaemon = true; start() }
                        pump(client.getInputStream(), target.getOutputStream())
                        down.join()
                    }
                }
            } catch (e: Exception) {
                if (!server.isClosed) throw e
            }
        }.apply { isDaemon = true }.start()
    }

    val port: Int get() = server.localPort

    override fun close() = server.close()

    private fun pump(input: InputStream, output: OutputStream) {
        try {
            val buffer = ByteArray(8192)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                output.write(buffer, 0, n)
                output.flush()
            }
        } catch (_: IOException) {
        }
    }
}

private fun readLine(input: InputStream): String {
    val out = java.io.ByteArrayOutputStream()
    while (true) {
        val value = input.read()
        if (value < 0) return String(out.toByteArray(), Charsets.ISO_8859_1)
        if (value == '\n'.code) {
            val bytes = out.toByteArray()
            val length = if (bytes.isNotEmpty() && bytes.last() == '\r'.code.toByte()) bytes.size - 1 else bytes.size
            return String(bytes, 0, length, Charsets.ISO_8859_1)
        }
        out.write(value)
    }
}
