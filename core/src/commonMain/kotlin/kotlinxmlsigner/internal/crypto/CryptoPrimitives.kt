package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.Digest
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.ReferenceDigestMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

private const val SHA256_BYTES = 32
private const val SHA384_BYTES = 48
private const val SHA512_BYTES = 64

/** The wire profile decides which digest is admissible before entering this boundary. */
internal enum class Sha2(val bytes: Int) {
    SHA_256(SHA256_BYTES),
    SHA_384(SHA384_BYTES),
    SHA_512(SHA512_BYTES);

    fun algorithmId(): CryptographyAlgorithmId<Digest> =
        when (this) {
            SHA_256 -> SHA256
            SHA_384 -> SHA384
            SHA_512 -> SHA512
        }
}

/** A missing algorithm and a failed provider operation are distinct failures. */
internal fun interface CryptoPrimitives {
    fun digest(algorithm: Sha2, input: ByteArray): ByteArray?
}

/** Stateless provider access. Each invocation creates its own hash operation. */
internal object OptimalCryptoPrimitives : CryptoPrimitives {
    override fun digest(algorithm: Sha2, input: ByteArray): ByteArray? {
        val id = algorithm.algorithmId()
        val digest = CryptographyProvider.Default.getOrNull(id) ?: return null
        return digest.hasher().hashBlocking(input)
    }
}

/** The caller owns worker dispatch and charges its canonical byte budget first. */
internal class ReferenceDigests(
    private val primitives: CryptoPrimitives = OptimalCryptoPrimitives,
    private val checkpoint: () -> Unit,
) : ReferenceDigestMatcher {
    fun digest(algorithm: Sha2, input: ByteArray): ByteArray {
        checkpoint()
        val result =
            primitiveResult(SignatureRejection.PROVIDER_FAILURE) {
                primitives.digest(algorithm, input)
            }
        checkpoint()
        if (result == null) rejectSignature(SignatureRejection.ALGORITHM_UNAVAILABLE)
        if (result.size != algorithm.bytes) rejectSignature(SignatureRejection.PROVIDER_FAILURE)
        return result
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean =
        matchesDigest(
            method = ReferenceDigestMethod.SHA256,
            canonicalBytes = canonicalBytes,
            expected = expected,
        )

    override fun matchesDigest(
        method: ReferenceDigestMethod,
        canonicalBytes: ByteArray,
        expected: ByteArray,
    ): Boolean {
        val algorithm =
            when (method) {
                ReferenceDigestMethod.SHA256 -> Sha2.SHA_256
                ReferenceDigestMethod.SHA384 -> Sha2.SHA_384
                ReferenceDigestMethod.SHA512 -> Sha2.SHA_512
            }
        val actual = digest(algorithm, canonicalBytes)
        if (actual.size != expected.size) return false
        var difference = 0
        for (index in actual.indices) {
            difference = difference or (actual[index].toInt() xor expected[index].toInt())
        }
        return difference == 0
    }
}

/** Sanitize only the provider operation. Propagate aborts before translating ordinary failures. */
internal inline fun <T> primitiveResult(reason: SignatureRejection, operation: () -> T): T =
    runCatching(operation).getOrElse { failure ->
        if (failure !is Exception) throw failure
        rethrowProviderAbort(failure)
        rejectSignature(reason)
    }
