package eu.appwerf.eapenroll

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.Socket
import java.net.URI
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * A small HTTP/1.1 client over a TLS socket it opens itself, for the EST
 * endpoints. Opening the socket here rather than through a URL connection
 * lets the caller add headers after the handshake, before the request is
 * written: an ML-DSA request signature covers a TLS exporter value, which
 * only exists once the handshake has finished.
 */
internal class EstHttp(
    private val serverUrl: String,
    private val socketFactory: SSLSocketFactory,
    private val resolve: (String) -> Array<InetAddress> = InetAddress::getAllByName,
) {
    class Response(
        val status: Int,
        val reason: String,
        private val headers: Map<String, String>,
        val body: ByteArray,
    ) {
        fun header(name: String): String? = headers[name.lowercase()]

        val contentType: String? get() = header("Content-Type")
    }

    /**
     * One request on a new connection. [afterHandshake] runs after the TLS
     * handshake and before anything is written; its headers join [headers].
     */
    fun request(
        method: String,
        path: String,
        contentType: String?,
        body: ByteArray?,
        bearer: String?,
        headers: Map<String, String> = emptyMap(),
        afterHandshake: (SSLSocket) -> Map<String, String> = { emptyMap() },
    ): Response {
        val uri = URI(serverUrl)
        val host = uri.host ?: throw IOException("The server URL has no host")
        val bareHost = host.removeSurrounding("[", "]")
        val port = if (uri.port != -1) uri.port else 443
        val socket = openTls(bareHost, port, uri)
        try {
            val requestHeaders = LinkedHashMap<String, String>()
            requestHeaders["Host"] = authority(host, port)
            requestHeaders["Accept"] = "*/*"
            requestHeaders["Connection"] = "close"
            bearer?.let { requestHeaders["Authorization"] = "Bearer $it" }
            requestHeaders.putAll(headers)
            requestHeaders.putAll(afterHandshake(socket))
            if (body != null) {
                contentType?.let { requestHeaders["Content-Type"] = it }
                requestHeaders["Content-Length"] = body.size.toString()
            } else if (method == "POST") {
                requestHeaders["Content-Length"] = "0"
            }

            val out = ByteArrayOutputStream()
            fun line(text: String) {
                out.write(text.toByteArray(Charsets.ISO_8859_1))
                out.write(CRLF)
            }
            line("$method /.well-known/est/$path HTTP/1.1")
            requestHeaders.forEach { (name, value) ->
                checkHeader(name, value)
                line("$name: $value")
            }
            out.write(CRLF)
            body?.let { out.write(it) }

            // One write, so the request can't go out in pieces.
            BufferedOutputStream(socket.outputStream).apply {
                write(out.toByteArray())
                flush()
            }
            return readResponse(BufferedInputStream(socket.inputStream), method)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun openTls(host: String, port: Int, uri: URI): SSLSocket {
        val proxy = ProxySelector.getDefault()?.select(uri)?.firstOrNull()
        val plain = if (proxy == null) {
            connect(host, port)
        } else when (proxy.type()) {
            Proxy.Type.SOCKS -> connectThroughSocks(proxy, host, port)
            Proxy.Type.HTTP -> {
                val given = proxy.address() as? InetSocketAddress
                    ?: throw IOException("The HTTP proxy has no network address")
                // Android's ProxySelector gives the proxy unresolved, even an
                // IP literal: resolve it, trying every address.
                val socket = connect(given.hostString, given.port)
                try {
                    socket.soTimeout = TIMEOUT_MS
                    connectThroughProxy(socket, host, port)
                    socket
                } catch (e: Exception) {
                    runCatching { socket.close() }
                    throw e
                }
            }
            else -> connect(host, port)
        }
        var tls: SSLSocket? = null
        try {
            // The plain socket is passed on so SNI and the handshake
            // session's peerHost are the host connected to: the pinned trust
            // manager checks the server certificate against it.
            tls = socketFactory.createSocket(plain, host, port, true) as SSLSocket
            tls.soTimeout = TIMEOUT_MS
            tls.startHandshake()
            return tls
        } catch (e: Exception) {
            // Close the TLS socket when it exists: with autoClose it closes
            // the plain one too. Closing only the plain one would leave the
            // TLS object to a finalizer, which on Android is a native
            // Conscrypt socket.
            runCatching { (tls ?: plain).close() }
            throw e
        }
    }

    /**
     * Connects to [host]:[port], trying every address it resolves to in
     * order with a new socket per attempt. If all fail, the last error is
     * thrown with the earlier ones added as suppressed.
     */
    private fun connect(host: String, port: Int): Socket {
        val failures = ArrayList<IOException>()
        for (address in resolve(host)) {
            val socket = Socket()
            try {
                socket.soTimeout = TIMEOUT_MS
                socket.connect(InetSocketAddress(address, port), TIMEOUT_MS)
                socket.soTimeout = TIMEOUT_MS
                return socket
            } catch (e: IOException) {
                runCatching { socket.close() }
                failures += e
            }
        }
        if (failures.isEmpty()) throw IOException("The server has no address: $host")
        throw failures.last().apply { failures.dropLast(1).forEach { addSuppressed(it) } }
    }

    /** Connects through a SOCKS proxy; the proxy resolves the target host. */
    private fun connectThroughSocks(proxy: Proxy, host: String, port: Int): Socket {
        val socket = Socket(proxy)
        try {
            socket.soTimeout = TIMEOUT_MS
            socket.connect(InetSocketAddress.createUnresolved(host, port), TIMEOUT_MS)
            socket.soTimeout = TIMEOUT_MS
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    /** Sends CONNECT and reads the proxy's answer headers; the connection must be 2xx. */
    private fun connectThroughProxy(socket: Socket, host: String, port: Int) {
        val target = "${authorityHost(host)}:$port"
        val request = "CONNECT $target HTTP/1.1\r\nHost: $target\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        BufferedOutputStream(socket.outputStream).apply {
            write(request)
            flush()
        }
        val input = socket.inputStream
        val status = readLine(input, MAX_LINE)
        val code = parseStatus(status) ?: throw IOException("Bad answer from the HTTP proxy: $status")
        if (code !in 200..299) throw IOException("The HTTP proxy refused the connection: $status")
        var headerBytes = 0
        while (true) {
            val line = readLine(input, MAX_LINE)
            headerBytes += line.toByteArray(Charsets.ISO_8859_1).size + 2
            if (headerBytes > MAX_HEADER_SECTION) throw IOException("The HTTP proxy's answer headers are too large")
            if (line.isEmpty()) break
        }
    }

    private fun readResponse(input: InputStream, method: String): Response {
        var status: Int
        var reason: String
        var responseHeaders: Map<String, String>
        var interim = 0
        while (true) {
            val statusLine = readLine(input, MAX_LINE)
            status = parseStatus(statusLine) ?: throw IOException("Bad HTTP status line: $statusLine")
            reason = statusLine.substringAfter(' ', "").substringAfter(' ', "")
            responseHeaders = readHeaders(input)
            // 1xx are interim, except 101: the real answer follows.
            if (status == 101) throw IOException("Unexpected 101 Switching Protocols")
            if (status !in 100..199) break
            if (++interim > 10) throw IOException("Too many interim HTTP responses")
        }

        if (method == "HEAD" || status == 204 || status == 304) {
            return Response(status, reason, responseHeaders, ByteArray(0))
        }
        val transferEncoding = responseHeaders["transfer-encoding"]
        val bodyInput: InputStream = when {
            // Chunked wins over Content-Length when both are present.
            transferEncoding?.split(',')?.any { it.trim().equals("chunked", ignoreCase = true) } == true ->
                ChunkedInputStream(input)
            else -> {
                val length = responseHeaders["content-length"]?.toLong()
                if (length != null) LengthInputStream(input, length) else input
            }
        }
        val body = if (status in 200..299) {
            Streams.readLimited(bodyInput, MAX_RESPONSE, "The response")
        } else {
            // Only the first line is used; a large error page mustn't hide
            // the status and the headers.
            Streams.readPrefix(bodyInput, MAX_ERROR_TEXT)
        }
        return Response(status, reason, responseHeaders, body)
    }

    private fun readHeaders(input: InputStream): Map<String, String> {
        val headers = LinkedHashMap<String, String>()
        var total = 0
        while (true) {
            val line = readLine(input, MAX_LINE)
            total += line.toByteArray(Charsets.ISO_8859_1).size + 2
            if (total > MAX_HEADER_SECTION) throw IOException("The HTTP response headers are too large")
            if (line.isEmpty()) return headers
            val colon = line.indexOf(':')
            if (colon <= 0) throw IOException("Bad HTTP header line: $line")
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            // Header names are case-insensitive. Content-Length must agree
            // with itself; Transfer-Encoding lines are combined. Other
            // headers keep the first value.
            when (name) {
                "content-length" -> {
                    val length = value.toLongOrNull()
                        ?: throw IOException("Bad Content-Length: $value")
                    if (length < 0) throw IOException("Negative Content-Length")
                    val previous = headers[name]
                    if (previous != null && previous != length.toString()) {
                        throw IOException("Conflicting Content-Length headers")
                    }
                    headers[name] = length.toString()
                }
                "transfer-encoding" -> {
                    headers[name] = headers[name]?.let { "$it, $value" } ?: value
                }
                else -> headers.putIfAbsent(name, value)
            }
        }
    }

    private fun parseStatus(line: String): Int? {
        if (!line.startsWith("HTTP/1.")) return null
        val rest = line.substringAfter(' ', "")
        val code = rest.substringBefore(' ').toIntOrNull() ?: return null
        return code.takeIf { it in 100..599 }
    }

    private fun authority(host: String, port: Int): String {
        val name = authorityHost(host)
        return if (port == 443) name else "$name:$port"
    }

    private fun authorityHost(host: String): String {
        val bare = host.removeSurrounding("[", "]")
        return if (bare.contains(':')) "[$bare]" else bare
    }

    private fun checkHeader(name: String, value: String) {
        require(name.none { it == '\r' || it == '\n' || it == '\u0000' }) { "Bad HTTP header name" }
        require(value.none { it == '\r' || it == '\n' || it == '\u0000' }) { "Bad HTTP header value" }
    }

    /** Reads through a body of a known length. */
    private class LengthInputStream(private val input: InputStream, private var remaining: Long) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val value = input.read()
            if (value < 0) throw IOException("The HTTP response body ended early")
            remaining--
            return value
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            if (len == 0) return 0
            val n = input.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n < 0) throw IOException("The HTTP response body ended early")
            remaining -= n
            return n
        }
    }

    /** Decodes a chunked body; chunk extensions and trailers are skipped. */
    private class ChunkedInputStream(private val input: InputStream) : InputStream() {
        private var remaining = 0L
        private var done = false

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else one[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (done) return -1
            if (remaining == 0L) {
                if (!nextChunk()) return -1
            }
            if (len == 0) return 0
            val n = input.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n < 0) throw IOException("The chunked response body ended early")
            remaining -= n
            if (remaining == 0L) {
                // The CRLF after the chunk's data.
                if (readLine(input, 2).isNotEmpty()) throw IOException("Bad chunked response")
            }
            return n
        }

        private fun nextChunk(): Boolean {
            val line = readLine(input, MAX_LINE)
            val size = line.substringBefore(';').trim().toLongOrNull(16)
                ?: throw IOException("Bad chunk size in the HTTP response")
            if (size < 0) throw IOException("Bad chunk size in the HTTP response")
            remaining = size
            if (size > 0) return true
            var trailerBytes = 0
            while (true) {
                val trailer = readLine(input, MAX_LINE)
                trailerBytes += trailer.toByteArray(Charsets.ISO_8859_1).size + 2
                if (trailerBytes > MAX_HEADER_SECTION) throw IOException("The HTTP trailers are too large")
                if (trailer.isEmpty()) break
            }
            done = true
            return false
        }
    }

    private companion object {
        private const val TIMEOUT_MS = 30_000
        private const val MAX_RESPONSE = 256 * 1024
        private const val MAX_ERROR_TEXT = 4096
        private const val MAX_LINE = 16 * 1024
        private const val MAX_HEADER_SECTION = 64 * 1024
        private val CRLF = "\r\n".toByteArray(Charsets.ISO_8859_1)

        /**
         * Reads one CRLF- or LF-terminated line, without the terminator, and
         * throws if it is longer than [limit] bytes. One byte at a time is
         * enough here and keeps the proxy's bytes exactly where they are.
         */
        private fun readLine(input: InputStream, limit: Int): String {
            val out = ByteArrayOutputStream()
            while (true) {
                val value = input.read()
                if (value < 0) throw IOException("The HTTP answer ended early")
                if (value == '\n'.code) {
                    val bytes = out.toByteArray()
                    val length = if (bytes.isNotEmpty() && bytes.last() == '\r'.code.toByte()) bytes.size - 1 else bytes.size
                    return String(bytes, 0, length, Charsets.ISO_8859_1)
                }
                out.write(value)
                if (out.size() > limit) throw IOException("An HTTP line is too long")
            }
        }
    }
}
