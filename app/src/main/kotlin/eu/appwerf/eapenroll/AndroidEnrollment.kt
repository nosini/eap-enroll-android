package eu.appwerf.eapenroll

import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.io.File
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

/**
 * Device credential keys in the Android Keystore: EC P-384 in the TEE, or in
 * StrongBox where StrongBox can make it (otherwise EC P-256 in StrongBox),
 * non-exportable.
 *
 * With a challenge, the key gets a hardware key attestation, which the
 * server may require. Tried in this order: StrongBox with attestation
 * (P-384 first, then P-256), TEE with attestation, then without attestation
 * (StrongBox, TEE). Attestation can fail for reasons that pass, e.g. while
 * the phone has no remotely provisioned attestation keys; a server that
 * requires it then refuses the request and the app retries later.
 */
class AndroidDeviceKeys(private val log: (String) -> Unit = {}) : DeviceKeys {
    override fun create(challenge: ByteArray?): String {
        val alias = PREFIX + UUID.randomUUID()
        val attempts = buildList {
            if (challenge != null) {
                add(true to challenge)
                add(false to challenge)
            }
            add(true to null)
            add(false to null)
        }
        var strongBoxAvailable = true
        // StrongBox P-384 is tried first in each StrongBox attempt. Once it
        // has failed without attestation (or StrongBox is unavailable), the
        // later attempts go straight to P-256; a failed attested attempt may
        // be a transient attestation failure, so the unattested attempt
        // tries P-384 again.
        var strongBoxP384Failed = false
        var failure: Exception? = null
        for ((strongBox, attestationChallenge) in attempts) {
            if (strongBox && !strongBoxAvailable) continue
            // Curves to try in this attempt, strongest first. A TEE key is
            // P-384, which the server requires when it comes with an ML-DSA key.
            val curves = buildList {
                if (strongBox && !strongBoxP384Failed) {
                    add("secp384r1" to KeyProperties.DIGEST_SHA384)
                }
                add(if (strongBox) "secp256r1" to KeyProperties.DIGEST_SHA256 else "secp384r1" to KeyProperties.DIGEST_SHA384)
            }
            for ((curve, digest) in curves) {
                val strongBoxP384 = strongBox && curve == "secp384r1"
                try {
                    generate(alias, strongBox, attestationChallenge, curve, digest)
                    val attested = attestation(alias)?.let { "attested, chain of ${it.size}" } ?: "not attested"
                    log("Device key generated (${describe(alias)}, $attested)")
                    return alias
                } catch (e: Exception) {
                    runCatching { delete(alias) }
                    if (strongBoxP384) {
                        // Only the failures the P-256 attempt below handles
                        // may fall back here; anything else is unexpected and
                        // is rethrown as it would be for P-256.
                        if (e !is GeneralSecurityException && e !is ProviderException &&
                            e !is StrongBoxUnavailableException) throw e
                        // A failure here may only mean this StrongBox has no
                        // P-384 key: fall back to P-256 in this attempt. A
                        // StrongBoxUnavailableException from the P-256 attempt
                        // below still marks StrongBox unavailable. Latch the
                        // failure only when StrongBox is unavailable or the
                        // attempt had no attestation: with attestation it may
                        // be transient, and the unattested attempt tries
                        // P-384 again.
                        if (e is StrongBoxUnavailableException || attestationChallenge == null) {
                            strongBoxP384Failed = true
                        }
                        log("StrongBox has no P-384 key, using P-256: ${Errors.describe(e)}")
                        continue
                    }
                    if (e is StrongBoxUnavailableException) {
                        strongBoxAvailable = false
                        break
                    }
                    if (e !is GeneralSecurityException && e !is ProviderException) throw e
                    failure = e
                    log("Generating the device key in ${if (strongBox) "StrongBox" else "the TEE"} " +
                        "${if (attestationChallenge != null) "with" else "without"} attestation failed: ${Errors.describe(e)}")
                    break
                }
            }
        }
        throw failure ?: IllegalStateException("No way to generate the device key")
    }

    private fun generate(
        alias: String,
        strongBox: Boolean,
        challenge: ByteArray?,
        curve: String,
        digest: String,
    ) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            // The CSR uses the key's hash; NONE because the TLS stack hashes
            // itself and signs the digest with NONEwithECDSA.
            .setDigests(KeyProperties.DIGEST_NONE, digest)
            .setIsStrongBoxBacked(strongBox)
            .apply { challenge?.let { setAttestationChallenge(it) } }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    override fun keyPair(alias: String): KeyPair {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw MissingDeviceKeyException(alias)
        return KeyPair(entry.certificate.publicKey, entry.privateKey)
    }

    /** A key generated without a challenge has only a self-signed certificate. */
    override fun attestation(alias: String): List<ByteArray>? =
        keyStore().getCertificateChain(alias)?.takeIf { it.size > 1 }?.map { it.encoded }

    override fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }

    override fun deleteOthers(keep: Set<String>) {
        val store = keyStore()
        store.aliases().toList().filter { it.startsWith(PREFIX) && it !in keep }.forEach { store.deleteEntry(it) }
    }

    /** Where the key lives (StrongBox, TEE or software), and whether it is attested. */
    fun describeWithAttestation(alias: String): String =
        describe(alias) + if (attestation(alias) != null) ", attested" else ", not attested"

    /** Where the key lives: StrongBox, TEE or software. */
    fun describe(alias: String): String = try {
        keySecurityLevel(keyPair(alias).private)
    } catch (e: Exception) {
        "unknown: ${e.message}"
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val PREFIX = "device-"
    }
}

/**
 * ML-DSA-87 keys for device credentials, in the Android Keystore's TEE.
 * StrongBox has no ML-DSA, so these are never StrongBox-backed. Android 17
 * QPR1 (API 37) has the Keystore algorithm; older phones and ones where the
 * platform feature is off get [MlDsaUnavailableException].
 */
// [create] checks the SDK level before the API-37 Keystore algorithm is used.
@SuppressLint("NewApi")
class AndroidMlDsaKeys(private val log: (String) -> Unit = {}) : MlDsaKeys {
    override fun create(challenge: ByteArray): String {
        if (Build.VERSION.SDK_INT < 37) {
            throw MlDsaUnavailableException("ML-DSA keys need Android 17 QPR1 or later")
        }
        val alias = PREFIX + UUID.randomUUID()
        var failure: Exception? = null
        for (attest in listOf(true, false)) {
            val error: Exception = try {
                generate(alias, if (attest) challenge else null)
                checkAlgorithm(alias)
                val chain = chain(alias)
                val attested = if (chain.size > 1) "attested, chain of ${chain.size}" else "not attested"
                log("ML-DSA key generated (${describe(alias)}, $attested)")
                return alias
            } catch (e: NoSuchAlgorithmException) {
                runCatching { delete(alias) }
                throw MlDsaUnavailableException("This Android can't make ML-DSA keys", e)
            } catch (e: MlDsaUnavailableException) {
                runCatching { delete(alias) }
                throw e
            } catch (e: GeneralSecurityException) {
                e
            } catch (e: ProviderException) {
                e
            }
            failure = error
            log("Generating the ML-DSA key ${if (attest) "with" else "without"} attestation failed: " +
                Errors.describe(error))
            runCatching { delete(alias) }
        }
        throw MlDsaUnavailableException("Couldn't make an ML-DSA key: ${failure?.message}", failure)
    }

    private fun generate(alias: String, challenge: ByteArray?) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            // Pure ML-DSA (FIPS 204), not HashML-DSA.
            .setDigests(KeyProperties.DIGEST_NONE)
            .apply { challenge?.let { setAttestationChallenge(it) } }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_87, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    /** The phone may fall back to another algorithm silently, so check the certificate's OID. */
    private fun checkAlgorithm(alias: String) {
        val oid = try {
            val spki = keyStore().getCertificate(alias)?.publicKey?.encoded
                ?: throw IllegalArgumentException("The Keystore has no certificate for the key")
            Der.parse(spki).children().firstOrNull()?.children()?.firstOrNull()?.encoded()
        } catch (e: Exception) {
            runCatching { delete(alias) }
            throw MlDsaUnavailableException("The Keystore made a key that isn't ML-DSA-87", e)
        }
        if (oid == null || !oid.contentEquals(Der.oid(ML_DSA_87_OID))) {
            runCatching { delete(alias) }
            throw MlDsaUnavailableException("The Keystore made a key that isn't ML-DSA-87")
        }
    }

    override fun chain(alias: String): List<ByteArray> {
        val chain = keyStore().getCertificateChain(alias)?.takeIf { it.isNotEmpty() }
            ?: throw MissingDeviceKeyException(alias)
        return chain.map { it.encoded }
    }

    override fun sign(alias: String, message: ByteArray): ByteArray {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw MissingDeviceKeyException(alias)
        val signature = Signature.getInstance("ML-DSA-87").run {
            initSign(entry.privateKey)
            update(message)
            sign()
        }
        if (signature.size != SIGNATURE_LENGTH) {
            throw GeneralSecurityException("ML-DSA signature is ${signature.size} bytes, not $SIGNATURE_LENGTH")
        }
        return signature
    }

    override fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }

    override fun deleteOthers(keep: Set<String>) {
        val store = keyStore()
        store.aliases().toList().filter { it.startsWith(PREFIX) && it !in keep }.forEach { store.deleteEntry(it) }
    }

    /** Where the key lives (TEE) and whether it is attested, or the error if it can't be read. */
    fun describeWithAttestation(alias: String): String = try {
        describe(alias) + if (attested(alias)) ", attested" else ", not attested"
    } catch (e: Exception) {
        "unknown: ${e.message}"
    }

    /** Where the key lives: TEE, or unknown if it is missing. */
    fun describe(alias: String): String = try {
        keySecurityLevel(keyPair(alias).private)
    } catch (e: Exception) {
        "unknown: ${e.message}"
    }

    private fun keyPair(alias: String): KeyPair {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw MissingDeviceKeyException(alias)
        return KeyPair(entry.certificate.publicKey, entry.privateKey)
    }

    private fun attested(alias: String): Boolean =
        keyStore().getCertificateChain(alias)?.size?.let { it > 1 } ?: false

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val PREFIX = "mldsa-"
        const val ML_DSA_87_OID = "2.16.840.1.101.3.4.3.19"
        const val SIGNATURE_LENGTH = 4627
    }
}

/**
 * The Keystore keys that encrypt the SLH-DSA keys at rest. They work while
 * the device is locked: renewals run in the background.
 */
class AndroidWrappingKeys : WrappingKeys {
    override fun create(alias: String) {
        KeystoreAes.generate(alias, unlockedDeviceRequired = false)
    }

    override fun exists(alias: String): Boolean = keyStore().containsAlias(alias)

    override fun encrypt(alias: String, plaintext: ByteArray): WrappingKeys.Encrypted {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key(alias))
        return WrappingKeys.Encrypted(cipher.iv, cipher.doFinal(plaintext))
    }

    override fun decrypt(alias: String, encrypted: WrappingKeys.Encrypted): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(alias), GCMParameterSpec(128, encrypted.iv))
        return cipher.doFinal(encrypted.ciphertext)
    }

    override fun delete(alias: String) = keyStore().deleteEntry(alias)

    override fun aliases(): List<String> = keyStore().aliases().toList()

    /** Where the key lives: StrongBox or TEE. */
    fun describe(alias: String): String {
        val key = key(alias)
        val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return securityLevel(info)
    }

    private fun key(alias: String): SecretKey =
        keyStore().getKey(alias, null) as? SecretKey ?: throw MissingDeviceKeyException(alias)

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}

/** Where [key] lives: StrongBox, TEE or software; throws if the KeyInfo can't be read. */
private fun keySecurityLevel(key: PrivateKey): String =
    securityLevel(KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java))

private fun securityLevel(info: KeyInfo): String {
    return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
        else -> "security level ${info.securityLevel}"
    }
}

/**
 * Wi-Fi keys in the KeyChain, for a work profile whose owner app delegates
 * certificate installation and selection to this app. The keys are
 * non-exportable and in the phone's secure hardware where it can make
 * the key's curve there; Wi-Fi uses them by alias.
 */
class KeyChainWifiKeys(
    private val context: Context,
    private val log: (String) -> Unit = {},
) : WifiKeys {
    // Null on a phone without device admin support.
    private val dpmOrNull: DevicePolicyManager? = context.getSystemService(DevicePolicyManager::class.java)
    private val dpm: DevicePolicyManager
        get() = dpmOrNull ?: throw IllegalStateException("The phone has no device policy service")

    private fun scopes(): List<String> =
        dpmOrNull?.getDelegatedScopes(null, context.packageName).orEmpty()

    override fun available(): Boolean {
        val scopes = scopes()
        return DevicePolicyManager.DELEGATION_CERT_INSTALL in scopes &&
            DevicePolicyManager.DELEGATION_CERT_SELECTION in scopes
    }

    /** Removing a key needs only the certificate installation scope. */
    override fun canDelete(): Boolean = DevicePolicyManager.DELEGATION_CERT_INSTALL in scopes()

    override fun create(alias: String, curve: String): KeyPair {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            // NONE for the TLS stack, as for the device key; the CSR uses SHA-384 or SHA-512.
            .setDigests(
                KeyProperties.DIGEST_NONE,
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA512,
            )
            .build()
        val attested = dpm.generateKeyPair(null, KeyProperties.KEY_ALGORITHM_EC, spec, 0)
            ?: throw IllegalStateException("The system didn't generate Wi-Fi key $alias")
        val keyPair = attested.keyPair
            ?: throw IllegalStateException("The system returned no key pair for Wi-Fi key $alias")
        val level = runCatching { keySecurityLevel(keyPair.private) }.getOrNull()
        log("Wi-Fi key $alias in the KeyChain" + (level?.let { " ($it)" } ?: ""))
        return keyPair
    }

    override fun store(alias: String, chain: List<X509Certificate>) {
        if (!dpm.setKeyPairCertificate(null, alias, chain, false)) {
            throw IllegalStateException("Storing the certificate for Wi-Fi key $alias in the KeyChain failed")
        }
        if (!dpm.grantKeyPairToWifiAuth(alias)) {
            throw IllegalStateException("Granting Wi-Fi key $alias to Wi-Fi failed")
        }
    }

    /**
     * removeKeyPair() succeeds for an alias that doesn't exist. hasKeyPair()
     * is asked only after a failure: for a key without a certificate yet,
     * the state a failed renewal leaves, its answer isn't settled.
     */
    override fun delete(alias: String) {
        if (dpm.removeKeyPair(null, alias)) return
        if (!dpm.hasKeyPair(alias)) return
        throw IllegalStateException("Removing Wi-Fi key $alias from the KeyChain failed")
    }
}

private const val ANDROID_KEYSTORE = "AndroidKeyStore"

/** Keeps the enrollment state as JSON in private preferences (backups are off). */
class PrefsStateStore(context: Context) : StateStore {
    private val prefs = context.getSharedPreferences("enrollment", Context.MODE_PRIVATE)
    private val settings = context.getSharedPreferences(NetworkPrefs.PREFS, Context.MODE_PRIVATE)

    // A state stored without the security mode takes the one the network
    // settings had, which the app used for it. That is saved right away, so
    // a later change in manual setup doesn't affect the enrollment.
    override fun load(): EnrollmentState? {
        val json = prefs.getString(KEY, null) ?: return null
        val state = EnrollmentState.parse(json, wpa3 = settings.getBoolean(NetworkPrefs.WPA3, false))
        // Best effort: if storing fails now, the next load tries again.
        if (!JSONObject(json).has("wpa3")) runCatching { save(state) }
        return state
    }

    override fun save(state: EnrollmentState?) {
        val editor = prefs.edit()
        if (state == null) editor.remove(KEY) else editor.putString(KEY, state.toJson().toString())
        check(editor.commit()) { "Could not save the enrollment state" }
    }

    private companion object {
        const val KEY = "state"
    }
}

/**
 * Installs the Wi-Fi certificate as this app's network suggestion. Adding a
 * suggestion for the same SSID and security type replaces the previous one
 * and its key; other suggestions of this app are removed afterwards.
 */
class SuggestionInstaller(private val context: Context, private val log: (String) -> Unit = {}) : WifiInstaller {
    private val wifi = context.getSystemService(WifiManager::class.java)

    override fun supportsTls13(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && wifi.isTlsV13Supported

    /**
     * Wi-Fi refuses suggestions while the user disallows the app's Wi-Fi
     * control (the app op behind STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED)
     * or, from Android 13, while an admin forbids adding networks.
     */
    override fun checkAllowed() {
        val appOps = context.getSystemService(AppOpsManager::class.java)
        val mode = appOps.unsafeCheckOpNoThrow(OP_CHANGE_WIFI_STATE, Process.myUid(), context.packageName)
        if (mode == AppOpsManager.MODE_IGNORED || mode == AppOpsManager.MODE_ERRORED) {
            throw WifiInstallException(WIFI_CONTROL_OFF)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.getSystemService(UserManager::class.java).hasUserRestriction(UserManager.DISALLOW_ADD_WIFI_CONFIG)
        ) {
            throw WifiInstallException(ADMIN_RESTRICTED)
        }
    }

    override fun isInstalled(profile: WifiProfile): Boolean =
        wifi.networkSuggestions.any { it.ssid == profile.ssid }

    override fun install(profile: WifiProfile, wpa3: Boolean, identity: String, key: WifiKey, chain: List<X509Certificate>) {
        val network = NetworkSettings(
            ssid = profile.ssid,
            identity = identity,
            serverDomain = profile.serverDomain,
            wpa3 = wpa3,
            caCertificates = profile.serverCaCertificates,
        )
        val suggestion = WifiSetup.suggestion(network, key, chain, notifyOnConnect = true)
        val status = wifi.addNetworkSuggestions(listOf(suggestion))
        when (status) {
            WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS -> {}
            WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED -> throw WifiInstallException(WIFI_CONTROL_OFF)
            WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_RESTRICTED_BY_ADMIN -> throw WifiInstallException(ADMIN_RESTRICTED)
            else -> throw WifiInstallException("Wi-Fi didn't take the network: ${WifiSetup.statusName(status)}")
        }
        log("Network suggestion for '${profile.ssid}' installed " +
            "(${if (network.wpa3) "WPA3-Enterprise only" else "WPA2/WPA3-Enterprise"}, " +
            "${if (key is WifiKey.InKeyChain) "key in the KeyChain" else "key imported by Wi-Fi"})")
        val stale = wifi.networkSuggestions.filter { it != suggestion }
        if (stale.isNotEmpty()) {
            val removed = wifi.removeNetworkSuggestions(stale)
            log("Removed ${stale.size} other suggestion(s): ${WifiSetup.statusName(removed)}")
        }
    }
}

private const val OP_CHANGE_WIFI_STATE = "android:change_wifi_state"
private const val WIFI_CONTROL_OFF = "The app may not change Wi-Fi networks. " +
    "Allow it under Settings > Apps > Special app access > Wi-Fi control, then tap \"Check now\"."
private const val ADMIN_RESTRICTED = "The device's administrator doesn't allow adding Wi-Fi networks."

/** Shared preference names of manual setup's network settings form. */
object NetworkPrefs {
    const val PREFS = "settings"
    const val WPA3 = "wpa3"
}

/** One place to build the enroller with its Android parts. */
object Enrollment {
    const val TAG = "EapEnroll"

    fun slhDsaKeys(context: Context, log: (String) -> Unit = {}): SlhDsaKeys =
        WrappedSlhDsaKeys(File(context.noBackupFilesDir, "slh-dsa"), AndroidWrappingKeys(), log)

    /**
     * [log] gets the enroller's messages; by default they also go to the
     * in-app activity log, which users can send in for bug reports.
     */
    fun enroller(
        context: Context,
        log: (String) -> Unit = { AppLog.add(it, toLogcat = false) },
    ): Enroller {
        val app = context.applicationContext
        // toLogcat is false above: both writes to logcat already.
        val both: (String) -> Unit = { Log.i(TAG, Untrusted.logText(it)); log(it) }
        return Enroller(
            AndroidDeviceKeys(both), SuggestionInstaller(app, both), PrefsStateStore(app), both,
            elapsedClock = SystemClock::elapsedRealtime,
            bootCount = { Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, 0) },
            wifiKeys = KeyChainWifiKeys(app, both),
            mlDsaKeys = AndroidMlDsaKeys(both),
            slhDsaKeys = slhDsaKeys(app, both),
            osBuild = { Build.FINGERPRINT },
        )
    }
}
