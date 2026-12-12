package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.SHA1
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

internal const val OCSP_KEY_HASH_BYTES = 20

/** RFC 6960 ResponderID.byKey only. Never offer this identifier hash as a digest or signature. */
@OptIn(DelicateCryptographyApi::class)
internal fun matchesOcspKeyIdentifier(
    expected: ByteArray,
    subjectPublicKey: ByteArray,
    checkpoint: () -> Unit,
): Boolean {
    require(expected.size == OCSP_KEY_HASH_BYTES && subjectPublicKey.size in 1..MAX_SPKI_BYTES)
    checkpoint()
    val actual =
        primitiveResult(SignatureRejection.PROVIDER_FAILURE) {
            CryptographyProvider.Default.getOrNull(SHA1)?.run {
                hasher().hashBlocking(subjectPublicKey)
            }
        }
    checkpoint()
    if (actual == null) rejectSignature(SignatureRejection.ALGORITHM_UNAVAILABLE)
    if (actual.size != OCSP_KEY_HASH_BYTES) rejectSignature(SignatureRejection.PROVIDER_FAILURE)
    return actual.contentEquals(expected)
}
