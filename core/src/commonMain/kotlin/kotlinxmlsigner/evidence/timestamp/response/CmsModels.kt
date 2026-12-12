package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

internal data class ResponseOperation(
    val limits: TimestampResponseLimits,
    val checkpoint: () -> Unit,
    val certificates: List<ByteArray>,
    val budget: PairedTimestampBudget?,
    val digests: ReferenceDigests,
)

internal fun ResponseOperation.matchesHash(
    algorithm: TimestampDigestAlgorithm,
    input: ByteArray,
    expected: ByteArray,
): Boolean {
    val actual =
        try {
            digests.digest(ResponseAlgorithms.sha2(algorithm), input)
        } catch (failure: SignatureOperationException) {
            if (failure.reason == SignatureRejection.ALGORITHM_UNAVAILABLE) {
                rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
            }
            rejectResponse(TimestampResponseRejection.PROVIDER_FAILURE)
        }
    return sameImprint(actual, expected)
}

internal fun sameImprint(actual: ByteArray, expected: ByteArray): Boolean {
    if (expected.size != actual.size) return false
    var difference = 0
    for (index in actual.indices) {
        difference = difference or (actual[index].toInt() xor expected[index].toInt())
    }
    return difference == 0
}

internal data class ParsedCmsToken(val envelope: CmsEnvelope, val attributes: ParsedAttributes)

internal data class AlgorithmIdentifier(val oid: String, val parameters: Asn1Element?)

internal data class EssBinding(
    val algorithm: TimestampDigestAlgorithm,
    val hash: ByteArray,
    val issuerSerial: Asn1Element?,
)

internal data class CmsSigner(
    val sid: Asn1Element,
    val digest: TimestampDigestAlgorithm,
    val attributes: Asn1Element,
    val signatureAlgorithm: AlgorithmIdentifier,
    val signature: ByteArray,
)

internal data class CmsEnvelope(
    val content: ByteArray,
    val certificates: List<ByteArray>,
    val isCertificatesPresent: Boolean,
    val signer: CmsSigner,
)
