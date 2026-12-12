package eu.appwerf.eapenroll

import android.net.wifi.WifiEnterpriseConfig
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSuggestion
import android.os.Build
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey

data class NetworkSettings(
    val ssid: String,
    val identity: String,
    val serverDomain: String,
    val wpa3: Boolean,
    val caCertificates: List<X509Certificate>,
)

object WifiSetup {
    /**
     * Builds an EAP-TLS suggestion with [key] and [chain]. A software key is
     * handed to Wi-Fi, which imports it; a KeyChain key is used by alias.
     * Server validation needs both the CA certificates and the domain. With
     * [notifyOnConnect], Wi-Fi sends this app
     * `ACTION_WIFI_NETWORK_SUGGESTION_POST_CONNECTION` after connecting (if
     * the app may read scan results).
     */
    fun suggestion(
        settings: NetworkSettings,
        key: WifiKey,
        chain: List<X509Certificate>,
        notifyOnConnect: Boolean = false,
    ): WifiNetworkSuggestion {
        require(settings.ssid.isNotEmpty()) { "SSID is empty" }
        // Android cuts a longer SSID off instead of refusing it.
        require(settings.ssid.toByteArray(Charsets.UTF_8).size <= 32) { "SSID is longer than 32 bytes" }
        require(settings.identity.isNotEmpty()) { "Identity is empty" }
        require(settings.serverDomain.isNotEmpty()) { "Server domain is empty" }
        require(settings.caCertificates.isNotEmpty()) { "No CA certificate imported" }

        val enterprise = WifiEnterpriseConfig().apply {
            eapMethod = WifiEnterpriseConfig.Eap.TLS
            phase2Method = WifiEnterpriseConfig.Phase2.NONE
            identity = settings.identity
            caCertificates = settings.caCertificates.toTypedArray()
            domainSuffixMatch = settings.serverDomain
            when (key) {
                is WifiKey.Imported -> setClientKeyEntryWithCertificateChain(key.privateKey, chain.toTypedArray())
                is WifiKey.InKeyChain -> setClientKeyPairAlias(key.alias)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                // The default minimum is TLS 1.0. Settable from Android 14.
                minimumTlsVersion = minimumTlsVersion(chain)
            }
        }

        val builder = WifiNetworkSuggestion.Builder()
            .setSsid(settings.ssid)
            .setIsAppInteractionRequired(notifyOnConnect)
        if (settings.wpa3) {
            builder.setWpa3EnterpriseStandardModeConfig(enterprise)
        } else {
            builder.setWpa2EnterpriseConfig(enterprise)
        }
        return builder.build()
    }

    /**
     * TLS 1.3 for a P-521 client key, otherwise TLS 1.2. In TLS 1.2 the
     * RADIUS server only accepts a client key on a curve the client offers
     * for key exchange, and Android offers no P-521 group.
     */
    fun minimumTlsVersion(chain: List<X509Certificate>): Int {
        val key = chain.firstOrNull()?.publicKey as? ECPublicKey
        return if (key != null && key.params.curve.field.fieldSize > 384) {
            WifiEnterpriseConfig.TLS_V1_3
        } else {
            WifiEnterpriseConfig.TLS_V1_2
        }
    }

    fun statusName(status: Int): String = when (status) {
        WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS -> "SUCCESS"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_INTERNAL -> "ERROR_INTERNAL"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED -> "ERROR_APP_DISALLOWED"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_DUPLICATE -> "ERROR_ADD_DUPLICATE"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_EXCEEDS_MAX_PER_APP ->
            "ERROR_ADD_EXCEEDS_MAX_PER_APP"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_REMOVE_INVALID -> "ERROR_REMOVE_INVALID"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_NOT_ALLOWED -> "ERROR_ADD_NOT_ALLOWED"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_INVALID -> "ERROR_ADD_INVALID"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_RESTRICTED_BY_ADMIN ->
            "ERROR_RESTRICTED_BY_ADMIN"
        else -> "status $status"
    }

    fun approvalName(status: Int): String = when (status) {
        WifiManager.STATUS_SUGGESTION_APPROVAL_UNKNOWN -> "UNKNOWN"
        WifiManager.STATUS_SUGGESTION_APPROVAL_PENDING -> "PENDING"
        WifiManager.STATUS_SUGGESTION_APPROVAL_APPROVED_BY_USER -> "APPROVED_BY_USER"
        WifiManager.STATUS_SUGGESTION_APPROVAL_REJECTED_BY_USER -> "REJECTED_BY_USER"
        WifiManager.STATUS_SUGGESTION_APPROVAL_APPROVED_BY_CARRIER_PRIVILEGE ->
            "APPROVED_BY_CARRIER_PRIVILEGE"
        else -> "status $status"
    }
}
