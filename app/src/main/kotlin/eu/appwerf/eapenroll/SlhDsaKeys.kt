package eu.appwerf.eapenroll

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.util.UUID
import javax.crypto.AEADBadTagException

/** SLH-DSA-SHA2-256f keys, one per device credential. No Android Keystore has SLH-DSA, so they are software keys. */
interface SlhDsaKeys {
    /** Generates a key and returns its alias. */
    fun create(): String

    /** Throws [MissingDeviceKeyException] if there is no usable key [alias]. */
    fun publicKey(alias: String): ByteArray

    /** A randomised signature with an empty context. Throws [MissingDeviceKeyException] if missing. */
    fun sign(alias: String, message: ByteArray): ByteArray

    fun delete(alias: String)

    fun deleteOthers(keep: Set<String>)
}

object NoSlhDsaKeys : SlhDsaKeys {
    override fun create(): String = throw GeneralSecurityException("This build can't store SLH-DSA keys")

    override fun publicKey(alias: String): ByteArray = throw MissingDeviceKeyException(alias)

    override fun sign(alias: String, message: ByteArray): ByteArray = throw MissingDeviceKeyException(alias)

    override fun delete(alias: String) {}

    override fun deleteOthers(keep: Set<String>) {}
}

/** Keys that encrypt other keys at rest: AES-256-GCM in the platform keystore on a phone. */
interface WrappingKeys {
    class Encrypted(val iv: ByteArray, val ciphertext: ByteArray)

    fun create(alias: String)

    fun exists(alias: String): Boolean

    fun encrypt(alias: String, plaintext: ByteArray): Encrypted

    /** The caller wipes the result. */
    fun decrypt(alias: String, encrypted: Encrypted): ByteArray

    fun delete(alias: String)

    fun aliases(): List<String>
}

/**
 * SLH-DSA keys in files in [dir], one per key, named after its alias. The
 * private key in it is encrypted with a wrapping key of its own under the
 * same alias, and is decrypted only while signing.
 */
class WrappedSlhDsaKeys(
    private val dir: File,
    private val wrapping: WrappingKeys,
    private val log: (String) -> Unit = {},
) : SlhDsaKeys {
    override fun create(): String {
        val alias = PREFIX + UUID.randomUUID()
        val key = SlhDsa.generateKeyPair()
        try {
            wrapping.create(alias)
            val encrypted = wrapping.encrypt(alias, key.privateKey)
            write(alias, StoredKey(alias, encrypted.iv, encrypted.ciphertext, key.publicKey).encode())
        } catch (e: Exception) {
            runCatching { delete(alias) }
            throw e
        } finally {
            key.privateKey.fill(0)
        }
        log("SLH-DSA key generated in software")
        return alias
    }

    override fun publicKey(alias: String): ByteArray = stored(alias).publicKey

    override fun sign(alias: String, message: ByteArray): ByteArray {
        val stored = stored(alias)
        val privateKey = try {
            wrapping.decrypt(alias, WrappingKeys.Encrypted(stored.iv, stored.ciphertext))
        } catch (e: AEADBadTagException) {
            // Only this one means damage: the Keystore wraps its own
            // failures, temporary ones too, in the other exceptions.
            throw MissingDeviceKeyException(alias)
        }
        try {
            return SlhDsa.sign(privateKey, message)
        } finally {
            privateKey.fill(0)
        }
    }

    override fun delete(alias: String) {
        File(dir, alias).delete()
        File(dir, alias + TEMPORARY).delete()
        wrapping.delete(alias)
    }

    override fun deleteOthers(keep: Set<String>) {
        val files = dir.list().orEmpty().filter { it.startsWith(PREFIX) && it.removeSuffix(TEMPORARY) !in keep }
        files.forEach { File(dir, it).delete() }
        wrapping.aliases().filter { it.startsWith(PREFIX) && it !in keep }.forEach(wrapping::delete)
    }

    /** A file that is gone or damaged, or whose wrapping key is gone, never becomes usable again. */
    private fun stored(alias: String): StoredKey {
        val file = File(dir, alias)
        if (!file.exists() || !wrapping.exists(alias)) throw MissingDeviceKeyException(alias)
        val stored = try {
            StoredKey.decode(file.readBytes())
        } catch (e: IllegalArgumentException) {
            throw MissingDeviceKeyException(alias)
        }
        if (stored.alias != alias || stored.publicKey.size != SlhDsa.PUBLIC_KEY_LENGTH ||
            stored.iv.size != IV_LENGTH || stored.ciphertext.size != SlhDsa.PRIVATE_KEY_LENGTH + TAG_LENGTH
        ) {
            throw MissingDeviceKeyException(alias)
        }
        return stored
    }

    /** On disk before the state names the key: the server may accept only this one from then on. */
    private fun write(alias: String, data: ByteArray) {
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("Could not create ${dir.name}")
        val temporary = File(dir, alias + TEMPORARY)
        FileOutputStream(temporary).use {
            it.write(data)
            it.fd.sync()
        }
        if (!temporary.renameTo(File(dir, alias))) throw IOException("Could not write the SLH-DSA key")
        // The new name too; if a file system can't, the rename still counts.
        runCatching { FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } }
    }

    companion object {
        const val PREFIX = "slhdsa-"
        private const val TEMPORARY = ".tmp"

        /** AES-GCM's, as every Cipher makes them by default. */
        private const val IV_LENGTH = 12
        private const val TAG_LENGTH = 16
    }
}
