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
import java.net.URI
import java.security.KeyStore
import java.util.Collections
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import org.junit.After
import org.junit.Assert.assertEquals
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

    private fun client() = EstClient(server.url, server.caFingerprint, ClientCredential(keys.keyPair(alias).private, listOf(credential)))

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
            FakeEstServer.Answer(200, certificates.body + "\r\n".repeat(140 * 1024), certificates.headers)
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
            assertEquals(profile, EstClient(server.url, server.caFingerprint).wifiProfile())
            assertTrue(server.requests.single().startsWith("GET /.well-known/est/wifi/profile HTTP/1.1\r\n"))
        }
    }

    @Test
    fun readsContentLengthAndBodiesToEof() {
        for (headers in listOf("Content-Length: ${json.toByteArray().size}\r\n", "")) {
            RawTlsServer { connection ->
                connection.readRequest()
                connection.write(answer(json, headers))
            }.use { server ->
                assertEquals(headers, profile, EstClient(server.url, server.caFingerprint).wifiProfile())
            }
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
            val client = EstClient(server.url, server.caFingerprint)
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
            assertThrows(IOException::class.java) { EstClient(server.url, server.caFingerprint).wifiProfile() }
        }
    }

    @Test
    fun refusesLineBreaksInHeaderValues() {
        RawTlsServer { connection -> runCatching { connection.readRequest() } }.use { server ->
            val context = EstTls.context(server.caFingerprint, null)
            assertThrows(IllegalArgumentException::class.java) {
                EstHttp(server.url, EstTls.socketFactory(context)).request(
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
            assertEquals(profile, EstClient(server.url, server.caFingerprint).wifiProfile())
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
            val http = EstHttp(server.url, EstTls.socketFactory(context)) { host ->
                assertEquals("localhost", host)
                arrayOf(InetAddress.getByName("127.0.0.2"), InetAddress.getLoopbackAddress())
            }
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
            val http = EstHttp("https://localhost:${server.localPort}", EstTls.socketFactory(context))
            assertThrows(IOException::class.java) {
                http.request("GET", "wifi/profile", null, null, null)
            }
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
                    assertEquals(profile, EstClient(server.url, server.caFingerprint).wifiProfile())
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
