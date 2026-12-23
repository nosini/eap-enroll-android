package eu.appwerf.eapenroll

import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * JSON form of [WifiProfile], as the server sends it and as the app stores
 * it. Anything malformed throws [IllegalArgumentException].
 *
 * Values are read by type, not with getString(): Android's org.json turns
 * null and numbers into strings there ("null" would pass as an SSID).
 */
object Profiles {
    fun parse(body: ByteArray): WifiProfile = try {
        fromJson(JSONObject(String(body, Charsets.UTF_8)))
    } catch (e: JSONException) {
        throw IllegalArgumentException("The Wi-Fi profile isn't valid JSON: ${e.message}", e)
    }

    fun fromJson(json: JSONObject): WifiProfile {
        // Not trimmed: leading and trailing spaces are valid in an SSID.
        val ssid = json.string("ssid")
        require(ssid.isNotEmpty() && ssid.toByteArray(Charsets.UTF_8).size <= 32) { "Invalid SSID in Wi-Fi profile" }
        val domain = Input.normalizeDomain(json.string("server_domain"))
        val array = json.opt("server_ca_certificates") as? JSONArray
            ?: throw IllegalArgumentException("Wi-Fi profile: server_ca_certificates is missing or not a list")
        val factory = CertificateFactory.getInstance("X.509")
        val certs = (0 until array.length()).map {
            val text = array.opt(it) as? String
                ?: throw IllegalArgumentException("Wi-Fi profile: a server CA certificate is not a string")
            val der = Base64.getDecoder().decode(text)
            require(der.isNotEmpty()) { "Wi-Fi profile: an empty server CA certificate" }
            try {
                factory.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
            } catch (e: CertificateException) {
                null
            } ?: throw IllegalArgumentException("Wi-Fi profile: a server CA certificate can't be read")
        }
        require(certs.isNotEmpty()) { "Wi-Fi profile has no server CA certificate" }
        certs.forEach {
            require(it.basicConstraints >= 0) { "Not a CA certificate in Wi-Fi profile: ${it.subjectX500Principal}" }
        }
        val curves = when (val value = json.opt("wifi_key_curves")) {
            null -> WifiKeyCurves.DEFAULT
            is JSONArray -> (0 until value.length()).map {
                (value.opt(it) as? String)?.takeIf(String::isNotBlank)
                    ?: throw IllegalArgumentException("Wi-Fi profile: a Wi-Fi key curve is not a name")
            }
            else -> throw IllegalArgumentException("Wi-Fi profile: wifi_key_curves is not a list")
        }
        require(curves.isNotEmpty()) { "Wi-Fi profile: wifi_key_curves is empty" }
        return WifiProfile(ssid, domain, certs, curves)
    }

    private val fingerprint = Regex("[0-9a-f]{64}")

    /**
     * The fingerprints of the service's SLH-DSA keys in a `wifi/profile`
     * answer, or null if the list is absent, empty or malformed: none of
     * these changes what the app has pinned, nor makes the profile invalid.
     */
    fun serverKeys(body: ByteArray): List<String>? {
        val array = try {
            JSONObject(String(body, Charsets.UTF_8)).opt("server_slh_dsa_keys") as? JSONArray
        } catch (e: JSONException) {
            null
        } ?: return null
        val keys = (0 until array.length()).map { index ->
            (array.opt(index) as? String)?.takeIf(fingerprint::matches) ?: return null
        }
        return keys.distinct().ifEmpty { null }
    }

    private fun JSONObject.string(name: String): String =
        opt(name) as? String ?: throw IllegalArgumentException("Wi-Fi profile: $name is missing or not a string")

    fun toJson(profile: WifiProfile): JSONObject = JSONObject().apply {
        put("ssid", profile.ssid)
        put("server_domain", profile.serverDomain)
        put("server_ca_certificates", JSONArray().apply {
            profile.serverCaCertificates.forEach { put(Base64.getEncoder().encodeToString(it.encoded)) }
        })
        put("wifi_key_curves", JSONArray(profile.wifiKeyCurves))
    }
}

/** The curves the app can make Wi-Fi keys on. */
object WifiKeyCurves {
    /** What a server that doesn't send `wifi_key_curves` accepts. */
    val DEFAULT = listOf("P-384")

    /** Server name to the JCA name, strongest first. P-256 is too weak for a Wi-Fi key. */
    private val KNOWN = linkedMapOf("P-521" to "secp521r1", "P-384" to "secp384r1")

    /**
     * The JCA names of the curves both the server ([serverCurves]) and the
     * app accept, strongest first. Empty if there are none. P-521 only with
     * [tls13]: in TLS 1.2 the RADIUS server checks the client key's curve
     * against the client's key exchange groups, and Android offers no
     * P-521 group.
     */
    fun usable(serverCurves: List<String>, tls13: Boolean): List<String> =
        KNOWN.filterKeys { it in serverCurves && (tls13 || it != "P-521") }.values.toList()

    /** The server's name for the JCA curve name [curve]. */
    fun serverName(curve: String): String = KNOWN.entries.first { it.value == curve }.key
}
