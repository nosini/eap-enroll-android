package eu.appwerf.eapenroll

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure SLH-DSA-SHA2-256f (FIPS 205), over the platform's SHA-256, SHA-512
 * and HMAC. Neither the Android Keystore nor the platform's providers have
 * this parameter set. The smaller signatures of 256s take about nine times
 * as long to make.
 *
 * Its security rests on the hash functions only, unlike ECDSA and ML-DSA.
 * The code has no branches or table lookups that depend on the private
 * key: which hashes are computed depends on the message digest, which is
 * public because it can be recomputed from the signature.
 */
object SlhDsa {
    /** The security parameter n: hash values and seeds are 32 bytes. */
    private const val N = 32
    const val PRIVATE_KEY_LENGTH = 4 * N
    const val PUBLIC_KEY_LENGTH = 2 * N
    const val SIGNATURE_LENGTH = 49_856

    /** Height of the hypertree, its number of layers, and the height of one tree in it. */
    private const val H = 68
    private const val D = 17
    private const val TREE_HEIGHT = H / D

    /** Height and number of the FORS trees. */
    private const val A = 9
    private const val K = 35

    private const val W = 16
    private const val WOTS_LENGTH = 67
    private const val SHORT_BLOCK = 64
    private const val LONG_BLOCK = 128
    private const val ADDRESS_LENGTH = 22

    // Address types.
    private const val WOTS_HASH = 0
    private const val WOTS_PK = 1
    private const val TREE = 2
    private const val FORS_TREE = 3
    private const val FORS_ROOTS = 4
    private const val WOTS_PRF = 5
    private const val FORS_PRF = 6

    class KeyPair(
        /** SK.seed, SK.prf, PK.seed and PK.root: 128 bytes. Never log it. */
        val privateKey: ByteArray,
        /** PK.seed and PK.root: 64 bytes. */
        val publicKey: ByteArray,
    )

    fun generateKeyPair(random: SecureRandom = SecureRandom()): KeyPair {
        val seeds = ByteArray(3 * N).also(random::nextBytes)
        try {
            return keyPair(seeds)
        } finally {
            seeds.fill(0)
        }
    }

    /** The key pair for SK.seed, SK.prf and PK.seed (FIPS 205, algorithm 18). */
    internal fun keyPair(seeds: ByteArray): KeyPair {
        require(seeds.size == 3 * N) { "SLH-DSA seeds must be ${3 * N} bytes" }
        val pkSeed = seeds.copyOfRange(2 * N, 3 * N)
        val hashes = Hashes(pkSeed, seeds.copyOf(N))
        try {
            val root = xmssTree(hashes, layer = D - 1, tree = 0, authFor = null, auth = null, authOffset = 0)
            return KeyPair(seeds + root, pkSeed + root)
        } finally {
            hashes.wipe()
        }
    }

    /**
     * Signs [message] with the context string [context], hedged with fresh
     * randomness. The signature is verified before it's returned: one
     * computed with a hardware fault could let others forge signatures.
     * The caller wipes [privateKey]; the copies made here are wiped here.
     */
    fun sign(privateKey: ByteArray, message: ByteArray, context: ByteArray = ByteArray(0)): ByteArray =
        sign(privateKey, message, context, ByteArray(N).also(SecureRandom()::nextBytes))

    /** The deterministic variant, only to compare with other implementations. */
    internal fun signDeterministic(privateKey: ByteArray, message: ByteArray, context: ByteArray): ByteArray =
        sign(privateKey, message, context, null)

    /** [optRand] is FIPS 205's opt_rand; PK.seed if null. */
    private fun sign(privateKey: ByteArray, message: ByteArray, context: ByteArray, optRand: ByteArray?): ByteArray {
        require(privateKey.size == PRIVATE_KEY_LENGTH) { "An SLH-DSA private key is $PRIVATE_KEY_LENGTH bytes" }
        val publicKey = privateKey.copyOfRange(2 * N, 4 * N)
        val pkSeed = publicKey.copyOf(N)
        val input = encode(message, context)
        val signature = ByteArray(SIGNATURE_LENGTH)

        val prfKey = privateKey.copyOfRange(N, 2 * N)
        val r = try {
            Mac.getInstance("HmacSHA512").run {
                init(SecretKeySpec(prfKey, "HmacSHA512"))
                update(optRand ?: pkSeed)
                doFinal(input).copyOf(N)
            }
        } finally {
            prfKey.fill(0)
        }
        r.copyInto(signature)

        val hashes = Hashes(pkSeed, privateKey.copyOf(N))
        try {
            val digest = Digest(r, publicKey, input)
            forsSign(hashes, digest, signature, N)
            var node = forsPublicKey(hashes, digest, signature, N)
            var tree = digest.tree
            var leaf = digest.leaf
            var offset = N + K * (A + 1) * N
            for (layer in 0 until D) {
                wotsSign(hashes, layer, tree, leaf, node, signature, offset)
                node = xmssTree(hashes, layer, tree, leaf, signature, offset + WOTS_LENGTH * N)
                leaf = (tree and ((1L shl TREE_HEIGHT) - 1)).toInt()
                tree = tree ushr TREE_HEIGHT
                offset += (WOTS_LENGTH + TREE_HEIGHT) * N
            }
        } finally {
            hashes.wipe()
        }
        if (!verify(publicKey, message, signature, context)) {
            throw GeneralSecurityException("The new SLH-DSA signature doesn't verify")
        }
        return signature
    }

    fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean {
        require(publicKey.size == PUBLIC_KEY_LENGTH) { "An SLH-DSA public key is $PUBLIC_KEY_LENGTH bytes" }
        if (signature.size != SIGNATURE_LENGTH) return false
        val hashes = Hashes(publicKey.copyOf(N), null)
        val digest = Digest(signature.copyOf(N), publicKey, encode(message, context))
        var node = forsPublicKey(hashes, digest, signature, N)
        var tree = digest.tree
        var leaf = digest.leaf
        var offset = N + K * (A + 1) * N
        for (layer in 0 until D) {
            node = wotsPublicKey(hashes, layer, tree, leaf, node, signature, offset)
            hashes.address(layer, tree, TREE)
            climb(hashes, node, leaf, TREE_HEIGHT, signature, offset + WOTS_LENGTH * N)
            leaf = (tree and ((1L shl TREE_HEIGHT) - 1)).toInt()
            tree = tree ushr TREE_HEIGHT
            offset += (WOTS_LENGTH + TREE_HEIGHT) * N
        }
        return MessageDigest.isEqual(node, publicKey.copyOfRange(N, 2 * N))
    }

    /** M' of pure SLH-DSA: a zero byte, the context with its length, and the message. */
    private fun encode(message: ByteArray, context: ByteArray): ByteArray {
        require(context.size <= 255) { "An SLH-DSA context string is at most 255 bytes" }
        return byteArrayOf(0, context.size.toByte()) + context + message
    }

    /** H_msg, split into the FORS indices and the hypertree position. */
    private class Digest(r: ByteArray, publicKey: ByteArray, input: ByteArray) {
        val fors: IntArray
        val tree: Long
        val leaf: Int

        init {
            val forsBytes = (K * A + 7) / 8
            val treeBytes = (H - TREE_HEIGHT + 7) / 8
            val length = forsBytes + treeBytes + (TREE_HEIGHT + 7) / 8

            // MGF1-SHA-512 over R, PK.seed and SHA-512(R, PK.seed, PK.root, M').
            val sha = MessageDigest.getInstance("SHA-512")
            sha.update(r)
            sha.update(publicKey)
            val inner = sha.digest(input)
            sha.update(r)
            sha.update(publicKey, 0, N)
            sha.update(inner)
            // At most 49 bytes, so MGF1's first block (counter 0) is enough.
            val out = sha.digest(ByteArray(4))
            check(length <= out.size)

            fors = IntArray(K) { i ->
                var value = 0
                for (bit in i * A until (i + 1) * A) {
                    value = (value shl 1) or ((out[bit / 8].toInt() shr (7 - bit % 8)) and 1)
                }
                value
            }
            var treeIndex = 0L
            for (i in forsBytes until forsBytes + treeBytes) treeIndex = (treeIndex shl 8) or (out[i].toLong() and 0xff)
            // All 64 bits: H - TREE_HEIGHT is 64.
            tree = treeIndex
            leaf = (out[length - 1].toInt() and 0xff) and ((1 shl TREE_HEIGHT) - 1)
        }
    }

    // FORS: k trees of 2^a leaves; the signature reveals one leaf of each.

    private fun forsSign(hashes: Hashes, digest: Digest, signature: ByteArray, start: Int) {
        val leaves = 1 shl A
        for (i in 0 until K) {
            val offset = start + i * (A + 1) * N
            val nodes = ByteArray(leaves * N)
            for (j in 0 until leaves) {
                val index = i * leaves + j
                hashes.address(0, digest.tree, FORS_PRF, digest.leaf, 0, index)
                hashes.prf(nodes, j * N)
                if (j == digest.fors[i]) nodes.copyInto(signature, offset, j * N, (j + 1) * N)
                hashes.address(0, digest.tree, FORS_TREE, digest.leaf, 0, index)
                hashes.f(nodes, j * N)
            }
            foldTree(hashes, nodes, A, i, digest.fors[i], signature, offset + N)
        }
    }

    private fun forsPublicKey(hashes: Hashes, digest: Digest, signature: ByteArray, start: Int): ByteArray {
        val roots = ByteArray(K * N)
        for (i in 0 until K) {
            val offset = start + i * (A + 1) * N
            val index = (i shl A) + digest.fors[i]
            val node = signature.copyOfRange(offset, offset + N)
            hashes.address(0, digest.tree, FORS_TREE, digest.leaf, 0, index)
            hashes.f(node, 0)
            climb(hashes, node, index, A, signature, offset + N)
            node.copyInto(roots, i * N)
        }
        hashes.address(0, digest.tree, FORS_ROOTS, digest.leaf, 0, 0)
        return ByteArray(N).also { hashes.compress(roots, 0, roots.size, it, 0) }
    }

    // XMSS: one tree of 2^hp WOTS+ keys per hypertree layer.

    /** The tree's root; with [authFor], also writes that leaf's authentication path to [auth]. */
    private fun xmssTree(
        hashes: Hashes,
        layer: Int,
        tree: Long,
        authFor: Int?,
        auth: ByteArray?,
        authOffset: Int,
    ): ByteArray {
        val leaves = 1 shl TREE_HEIGHT
        val nodes = ByteArray(leaves * N)
        val chains = ByteArray(WOTS_LENGTH * N)
        for (leaf in 0 until leaves) {
            for (chain in 0 until WOTS_LENGTH) {
                hashes.address(layer, tree, WOTS_PRF, leaf, chain, 0)
                hashes.prf(chains, chain * N)
                hashes.address(layer, tree, WOTS_HASH, leaf, chain, 0)
                hashes.chain(chains, chain * N, 0, W - 1)
            }
            hashes.address(layer, tree, WOTS_PK, leaf, 0, 0)
            hashes.compress(chains, 0, chains.size, nodes, leaf * N)
        }
        hashes.address(layer, tree, TREE)
        return foldTree(hashes, nodes, TREE_HEIGHT, 0, authFor ?: 0, auth, authOffset)
    }

    /**
     * Hashes the 2^[height] leaves in [nodes] up to the root, in place.
     * [treeIndex] is this tree's number among trees sharing one address
     * (FORS). Writes the authentication path of [leaf] to [auth], if given.
     */
    private fun foldTree(
        hashes: Hashes,
        nodes: ByteArray,
        height: Int,
        treeIndex: Int,
        leaf: Int,
        auth: ByteArray?,
        authOffset: Int,
    ): ByteArray {
        for (level in 0 until height) {
            val sibling = (leaf shr level) xor 1
            auth?.let { nodes.copyInto(it, authOffset + level * N, sibling * N, (sibling + 1) * N) }
            val parents = 1 shl (height - level - 1)
            for (i in 0 until parents) {
                hashes.position(level + 1, treeIndex * parents + i)
                hashes.compress(nodes, 2 * i * N, 2 * N, nodes, i * N)
            }
        }
        return nodes.copyOf(N)
    }

    /** Replaces the leaf in [node] with the root its authentication path leads to. */
    private fun climb(hashes: Hashes, node: ByteArray, leaf: Int, height: Int, auth: ByteArray, authOffset: Int) {
        val pair = ByteArray(2 * N)
        for (level in 0 until height) {
            val right = (leaf shr level) and 1
            node.copyInto(pair, right * N)
            auth.copyInto(pair, (1 - right) * N, authOffset + level * N, authOffset + (level + 1) * N)
            hashes.position(level + 1, leaf shr (level + 1))
            hashes.compress(pair, 0, pair.size, node, 0)
        }
    }

    // WOTS+: signs one node with 67 hash chains of 16 steps.

    private fun wotsSign(
        hashes: Hashes, layer: Int, tree: Long, leaf: Int, node: ByteArray, signature: ByteArray, offset: Int,
    ) {
        val steps = wotsSteps(node)
        for (chain in 0 until WOTS_LENGTH) {
            hashes.address(layer, tree, WOTS_PRF, leaf, chain, 0)
            hashes.prf(signature, offset + chain * N)
            hashes.address(layer, tree, WOTS_HASH, leaf, chain, 0)
            hashes.chain(signature, offset + chain * N, 0, steps[chain])
        }
    }

    private fun wotsPublicKey(
        hashes: Hashes, layer: Int, tree: Long, leaf: Int, node: ByteArray, signature: ByteArray, offset: Int,
    ): ByteArray {
        val steps = wotsSteps(node)
        val chains = signature.copyOfRange(offset, offset + WOTS_LENGTH * N)
        for (chain in 0 until WOTS_LENGTH) {
            hashes.address(layer, tree, WOTS_HASH, leaf, chain, 0)
            hashes.chain(chains, chain * N, steps[chain], W - 1)
        }
        hashes.address(layer, tree, WOTS_PK, leaf, 0, 0)
        return ByteArray(N).also { hashes.compress(chains, 0, chains.size, it, 0) }
    }

    /** The node's 64 hex digits and the 3 digits of their checksum. */
    private fun wotsSteps(node: ByteArray): IntArray {
        val steps = IntArray(WOTS_LENGTH)
        var checksum = 0
        for (i in 0 until 2 * N) {
            steps[i] = (node[i / 2].toInt() shr (if (i % 2 == 0) 4 else 0)) and 0xf
            checksum += W - 1 - steps[i]
        }
        for (i in 0 until 3) steps[2 * N + i] = (checksum shr (8 - 4 * i)) and 0xf
        return steps
    }

    /**
     * The tweakable hash functions with one key's PK.seed and the current
     * address. SHA-256 for the short inputs, SHA-512 for the rest (FIPS 205,
     * section 11.2.2). Not thread-safe.
     */
    private class Hashes(pkSeed: ByteArray, private val skSeed: ByteArray?) {
        private val sha256 = MessageDigest.getInstance("SHA-256")
        private val sha512 = MessageDigest.getInstance("SHA-512")

        /** PK.seed padded to a block, the compressed address, and one value. */
        private val short = pkSeed.copyOf(SHORT_BLOCK + ADDRESS_LENGTH + N)

        /** PK.seed padded to a block, and the compressed address. */
        private val long = pkSeed.copyOf(LONG_BLOCK + ADDRESS_LENGTH)
        private val full = ByteArray(64)

        fun address(layer: Int, tree: Long, type: Int, keyPair: Int = 0, second: Int = 0, third: Int = 0) {
            short[SHORT_BLOCK] = layer.toByte()
            for (i in 0 until 8) short[SHORT_BLOCK + 1 + i] = (tree ushr (56 - 8 * i)).toByte()
            short[SHORT_BLOCK + 9] = type.toByte()
            putInt(10, keyPair)
            position(second, third)
        }

        /** The address's last two words: chain and hash, or tree height and index. */
        fun position(second: Int, third: Int) {
            putInt(14, second)
            putInt(18, third)
        }

        private fun putInt(at: Int, value: Int) {
            for (i in 0 until 4) short[SHORT_BLOCK + at + i] = (value ushr (24 - 8 * i)).toByte()
        }

        fun prf(out: ByteArray, offset: Int) {
            checkNotNull(skSeed) { "No private key" }.copyInto(short, SHORT_BLOCK + ADDRESS_LENGTH)
            sha256.update(short)
            sha256.digest(out, offset, N)
        }

        /** F, in place. */
        fun f(value: ByteArray, offset: Int) {
            value.copyInto(short, SHORT_BLOCK + ADDRESS_LENGTH, offset, offset + N)
            sha256.update(short)
            sha256.digest(value, offset, N)
        }

        /** Applies F for the steps from [from] until [to], in place. */
        fun chain(value: ByteArray, offset: Int, from: Int, to: Int) {
            for (step in from until to) {
                putInt(18, step)
                f(value, offset)
            }
        }

        /** H and T_l. */
        fun compress(input: ByteArray, offset: Int, length: Int, out: ByteArray, outOffset: Int) {
            short.copyInto(long, LONG_BLOCK, SHORT_BLOCK, SHORT_BLOCK + ADDRESS_LENGTH)
            sha512.update(long)
            sha512.update(input, offset, length)
            sha512.digest(full, 0, full.size)
            full.copyInto(out, outOffset, 0, N)
        }

        fun wipe() {
            skSeed?.fill(0)
            short.fill(0)
        }
    }
}
