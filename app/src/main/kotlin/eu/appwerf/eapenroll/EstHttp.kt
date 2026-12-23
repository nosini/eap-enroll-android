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
import java.net.SocketTimeoutException
import java.net.URI
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * A small HTTP/1.1 client over a TLS socket it opens itself, for the EST
 * endpoints. Opening the socket here rather than through a URL connection
 * lets the caller add headers after the handshake, before the request is
 * written: a request signature covers a TLS exporter value, which only
 * exists once the handshake has finished. It also lets the caller send a
 * request only after an earlier one on the same connection was answered
 * well, as the server proof needs.
 */
internal class EstHttp(
    private val serverUrl: String,
    private val socketFactory: SSLSocketFactory,
    private val resolve: (String) -> Array<InetAddress> = InetAddress::getAllByName,
    /** The total time one connection may take, from connecting to the last finished answer. */
    private val deadlineMs: Long = DEFAULT_DEADLINE_MS,
    /** A monotonic millisecond clock, injectable for tests. */
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    class Response(
        val status: Int,
        val reason: String,
        private val headers: Map<String, String>,
        val body: ByteArray,
        /** Whether the answer was read to its end and the server keeps the connection open. */
        internal val persistent: Boolean,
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
    ): Response = connect { connection ->
        connection.request(method, path, contentType, body, bearer, headers + afterHandshake(connection.socket))
    }

    /**
     * Opens a new connection for [use] and closes it afterwards. All of it,
     * from connecting to the last answer, has to finish within the deadline.
     */
    fun <T> connect(use: (Connection) -> T): T {
        val uri = URI(serverUrl)
        val host = uri.host ?: throw IOException("The server URL has no host")
        val bareHost = host.removeSurrounding("[", "]")
        val port = if (uri.port != -1) uri.port else 443
        val deadline = Deadline(deadlineMs, clock)
        // Reads inside the TLS handshake don't go through this class, so
        // a peer sending its handshake one byte at a time would only meet
        // the per-read limit. Closing the socket at the deadline ends that,
        // and anything else still blocked.
        val watchdog = WATCHDOG.schedule({ deadline.expire() }, deadlineMs, TimeUnit.MILLISECONDS)
        try {
            val socket = openTls(bareHost, port, uri, deadline)
            try {
                return use(Connection(socket, authority(host, port), deadline))
            } finally {
                runCatching { socket.close() }
            }
        } catch (e: IOException) {
            if (deadline.expired) {
                val timeout = SocketTimeoutException("The server took too long to answer")
                timeout.initCause(e)
                throw timeout
            }
            throw e
        } finally {
            watchdog.cancel(false)
        }
    }

    /**
     * An open TLS connection. It never reconnects: once the server has
     * closed it, or said it will, further requests fail.
     */
    inner class Connection internal constructor(
        val socket: SSLSocket,
        private val authority: String,
        private val deadline: Deadline,
    ) {
        private val input = BufferedInputStream(DeadlineInputStream(socket.inputStream, socket, deadline))

        /** Whether another request can be sent on this connection. */
        var reusable = true
            private set

        /** [last]: asks the server to close the connection after its answer. */
        fun request(
            method: String,
            path: String,
            contentType: String?,
            body: ByteArray?,
            bearer: String?,
            headers: Map<String, String> = emptyMap(),
            last: Boolean = true,
        ): Response {
            if (!reusable) throw IOException("The server closed the connection")
            // Until this request has been answered in full.
            reusable = false
            val requestHeaders = LinkedHashMap<String, String>()
            requestHeaders["Host"] = authority
            requestHeaders["Accept"] = "*/*"
            if (last) requestHeaders["Connection"] = "close"
            bearer?.let { requestHeaders["Authorization"] = "Bearer $it" }
            requestHeaders.putAll(headers)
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

            deadline.check()
            // One write, so the request can't go out in pieces.
            BufferedOutputStream(socket.outputStream).apply {
                write(out.toByteArray())
                flush()
            }
            return readResponse(input, method).also { reusable = !last && it.persistent }
        }
    }

    private fun openTls(host: String, port: Int, uri: URI, deadline: Deadline): SSLSocket {
        val proxy = ProxySelector.getDefault()?.select(uri)?.firstOrNull()
        val plain = if (proxy == null) {
            connect(host, port, deadline)
        } else when (proxy.type()) {
            Proxy.Type.SOCKS -> connectThroughSocks(proxy, host, port, deadline)
            Proxy.Type.HTTP -> {
                val given = proxy.address() as? InetSocketAddress
                    ?: throw IOException("The HTTP proxy has no network address")
                // Android's ProxySelector gives the proxy unresolved, even an
                // IP literal: resolve it, trying every address.
                val socket = connect(given.hostString, given.port, deadline)
                try {
                    deadline.applyTo(socket)
                    connectThroughProxy(socket, host, port, deadline)
                    socket
                } catch (e: Exception) {
                    runCatching { socket.close() }
                    throw e
                }
            }
            else -> connect(host, port, deadline)
        }
        var tls: SSLSocket? = null
        try {
            deadline.check()
            // The plain socket is passed on so SNI and the handshake
            // session's peerHost are the host connected to: the pinned trust
            // manager checks the server certificate against it.
            tls = socketFactory.createSocket(plain, host, port, true) as SSLSocket
            deadline.applyTo(tls)
            tls.startHandshake()
            deadline.check()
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
    private fun connect(host: String, port: Int, deadline: Deadline): Socket {
        val failures = ArrayList<IOException>()
        for (address in resolve(host)) {
            val timeout = deadline.timeoutMs()
            val socket = Socket()
            deadline.watch(socket)
            try {
                socket.soTimeout = timeout
                socket.connect(InetSocketAddress(address, port), timeout)
                deadline.applyTo(socket)
                return socket
            } catch (e: IOException) {
                runCatching { socket.close() }
                deadline.check(e)
                failures += e
            }
        }
        if (failures.isEmpty()) throw IOException("The server has no address: $host")
        throw failures.last().apply { failures.dropLast(1).forEach { addSuppressed(it) } }
    }

    /** Connects through a SOCKS proxy; the proxy resolves the target host. */
    private fun connectThroughSocks(proxy: Proxy, host: String, port: Int, deadline: Deadline): Socket {
        val socket = Socket(proxy)
        deadline.watch(socket)
        try {
            val timeout = deadline.timeoutMs()
            socket.soTimeout = timeout
            socket.connect(InetSocketAddress.createUnresolved(host, port), timeout)
            deadline.applyTo(socket)
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            deadline.check(e)
            throw e
        }
    }

    /** Sends CONNECT and reads the proxy's answer headers; the connection must be 2xx. */
    private fun connectThroughProxy(socket: Socket, host: String, port: Int, deadline: Deadline) {
        val target = "${authorityHost(host)}:$port"
        val request = "CONNECT $target HTTP/1.1\r\nHost: $target\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        deadline.check()
        BufferedOutputStream(socket.outputStream).apply {
            write(request)
            flush()
        }
        // Not buffered: bytes past the proxy's headers belong to the TLS
        // handshake on the same socket, which wraps it directly.
        val input = DeadlineInputStream(socket.inputStream, socket, deadline)
        val status = readLine(input, MAX_LINE)
        val code = parseStatus(status) ?: throw IOException("Bad answer from the HTTP proxy: ${Untrusted.text(status)}")
        if (code !in 200..299) throw IOException("The HTTP proxy refused the connection: ${Untrusted.text(status)}")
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
        var http11: Boolean
        var interim = 0
        while (true) {
            val statusLine = readLine(input, MAX_LINE)
            status = parseStatus(statusLine) ?: throw IOException("Bad HTTP status line: ${Untrusted.text(statusLine)}")
            reason = statusLine.substringAfter(' ', "").substringAfter(' ', "")
            http11 = statusLine.startsWith("HTTP/1.1 ")
            responseHeaders = readHeaders(input)
            // 1xx are interim, except 101: the real answer follows.
            if (status == 101) throw IOException("Unexpected 101 Switching Protocols")
            if (status !in 100..199) break
            if (++interim > 10) throw IOException("Too many interim HTTP responses")
        }

        val keepsOpen = http11 && responseHeaders["connection"].orEmpty().split(',')
            .none { it.trim().equals("close", ignoreCase = true) }
        if (method == "HEAD" || status == 204 || status == 304) {
            return Response(status, reason, responseHeaders, ByteArray(0), keepsOpen)
        }
        // Only chunked transfer coding is understood, on its own: gzip
        // (alone or combined with chunked) is refused rather than read
        // as if it were the plain body. Chunked wins over Content-Length
        // when both are present.
        val transferEncoding = responseHeaders["transfer-encoding"]
        val bodyInput: InputStream = when {
            transferEncoding == null -> {
                val length = responseHeaders["content-length"]?.toLong()
                if (length != null) LengthInputStream(input, length) else input
            }
            transferEncoding.equals("chunked", ignoreCase = true) -> ChunkedInputStream(input)
            else -> throw IOException("Unsupported Transfer-Encoding: ${Untrusted.text(transferEncoding)}")
        }
        val success = status in 200..299
        val body = if (success) {
            Streams.readLimited(bodyInput, MAX_RESPONSE, "The response")
        } else {
            // Only the first line is used; a large error page mustn't hide
            // the status and the headers.
            Streams.readPrefix(bodyInput, MAX_ERROR_TEXT)
        }
        // Without a length the body ends with the connection, and an error's
        // body may not have been read to its end.
        // With both headers, where the body ends is ambiguous (RFC 9112,
        // section 6.3).
        val delimited = (transferEncoding != null) != (responseHeaders["content-length"] != null)
        return Response(status, reason, responseHeaders, body, keepsOpen && success && delimited)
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
            if (colon <= 0) throw IOException("Bad HTTP header line: ${Untrusted.text(line)}")
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            // Header names are case-insensitive. Content-Length must agree
            // with itself; Transfer-Encoding and Connection lines are
            // combined. Other headers keep the first value.
            when (name) {
                "content-length" -> {
                    // Digits only: toLongOrNull also accepts a sign.
                    if (value.isEmpty() || value.any { it !in '0'..'9' }) {
                        throw IOException("Bad Content-Length: ${Untrusted.text(value)}")
                    }
                    val length = value.toLongOrNull()
                        ?: throw IOException("Bad Content-Length: ${Untrusted.text(value)}")
                    val previous = headers[name]
                    if (previous != null && previous != length.toString()) {
                        throw IOException("Conflicting Content-Length headers")
                    }
                    headers[name] = length.toString()
                }
                "transfer-encoding", "connection" -> {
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

    /**
     * The total time one connection may take: connecting (directly or through
     * a proxy), the handshake, writing, and reading the whole answers. The
     * per-read limit stays [TIMEOUT_MS]; each blocking step gets at most
     * what is left of the total, so a peer answering one byte at a time
     * under the per-read limit still runs out of time.
     */
    internal class Deadline(private val limitMs: Long, clock: () -> Long) {
        private val clock: () -> Long = clock
        private val endMs = clock() + limitMs

        @Volatile
        var expired = false
            private set

        @Volatile
        private var watched: Socket? = null

        /** [socket] is closed if the deadline passes while it is in use. */
        fun watch(socket: Socket) {
            watched = socket
            if (expired) runCatching { socket.close() }
        }

        /** From the watchdog thread: the time is up, so close the socket in use. */
        fun expire() {
            expired = true
            runCatching { watched?.close() }
        }

        fun check(cause: Throwable? = null) {
            if (expired || endMs - clock() <= 0) {
                // A SocketTimeoutException, as Errors.describe() expects for
                // the Nearby devices hint; a plain IOException hid it. The
                // cause constructor it lacks is set with initCause().
                val timeout = SocketTimeoutException("The server took too long to answer")
                if (cause != null) timeout.initCause(cause)
                throw timeout
            }
        }

        /** The per-read timeout clamped to the remaining budget, at least 1 ms. */
        fun timeoutMs(): Int {
            check()
            // At least 1 ms: a socket timeout of 0 would wait forever.
            return minOf(TIMEOUT_MS.toLong(), endMs - clock()).toInt().coerceAtLeast(1)
        }

        fun applyTo(socket: Socket) {
            watch(socket)
            socket.soTimeout = timeoutMs()
        }
    }

    /**
     * Re-clamps the socket's timeout to the remaining budget before every
     * read. Reads nothing ahead, so it is safe on a socket that is then
     * wrapped for TLS.
     */
    private class DeadlineInputStream(
        private val input: InputStream,
        private val socket: Socket,
        private val deadline: Deadline,
    ) : InputStream() {
        override fun read(): Int {
            deadline.applyTo(socket)
            return try {
                input.read()
            } catch (e: SocketTimeoutException) {
                // The budget clamped this read: report the deadline, not
                // the bare socket timeout. A timeout with budget left is
                // the per-read limit and goes on as it is.
                deadline.check(e)
                throw e
            }
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            deadline.applyTo(socket)
            return try {
                input.read(b, off, len)
            } catch (e: SocketTimeoutException) {
                deadline.check(e)
                throw e
            }
        }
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
            // Hex digits only: toLongOrNull(16) also accepts a sign.
            val sizeText = line.substringBefore(';').trim()
            if (sizeText.isEmpty() || sizeText.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
                throw IOException("Bad chunk size in the HTTP response")
            }
            val size = sizeText.toLongOrNull(16)
                ?: throw IOException("Bad chunk size in the HTTP response")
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
        private const val DEFAULT_DEADLINE_MS = 90_000L

        /** Closes sockets whose request ran past its deadline; one daemon thread for all requests. */
        private val WATCHDOG = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "EstHttp deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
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
