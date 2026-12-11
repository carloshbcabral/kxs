package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import java.security.MessageDigest
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal object ResponseBinding {
    fun check(
        info: ParsedTstInfo,
        envelope: CmsEnvelope,
        signer: CertificateCandidate,
        operation: ResponseOperation,
    ) {
        val expected = checkNotNull(operation.expected)
        imprint(info, expected.algorithm, expected.digest)
        operation.checkpoint()
        expected.nonce?.let { expectedNonce ->
            val actual =
                info.optional.nonce ?: rejectResponse(TimestampResponseRejection.NONCE_MISMATCH)
            val isEqual =
                responseNative(TimestampResponseRejection.NONCE_MISMATCH) {
                    Asn1Integer.fromUnsignedByteArray(expectedNonce) ==
                        Asn1Integer.fromUnsignedByteArray(actual.magnitude)
                }
            if (!isEqual) {
                rejectResponse(TimestampResponseRejection.NONCE_MISMATCH)
            }
        }
        policy(info.policy, operation)
        if (expected.isCertificateRequested) {
            if (!envelope.certificates.any { it.contentEquals(signer.der) }) {
                rejectResponse(TimestampResponseRejection.CERTREQ_MISMATCH)
            }
        } else if (envelope.isCertificatesPresent) {
            rejectResponse(TimestampResponseRejection.CERTREQ_MISMATCH)
        }
    }

    fun checkEmbedded(
        info: ParsedTstInfo,
        expected: EmbeddedTimestampImprint,
        operation: ResponseOperation,
    ) {
        imprint(info, expected.algorithm, expected.copyDigest())
        policy(info.policy, operation)
    }

    fun checkEmbeddedCanonicalInput(
        info: ParsedTstInfo,
        input: ByteArray,
        operation: ResponseOperation,
    ) {
        operation.checkpoint()
        val algorithm = info.imprint.algorithm
        val expected = ResponseAlgorithms.hash(algorithm, input)
        imprint(info, algorithm, expected)
        policy(info.policy, operation)
    }

    private fun imprint(
        info: ParsedTstInfo,
        algorithm: TimestampDigestAlgorithm,
        digest: ByteArray,
    ) {
        if (
            info.imprint.algorithm != algorithm ||
                !MessageDigest.isEqual(info.imprint.digest, digest)
        ) {
            rejectResponse(TimestampResponseRejection.IMPRINT_MISMATCH)
        }
    }

    private fun policy(policy: String, operation: ResponseOperation) {
        operation.checkpoint()
        val requested = operation.expected?.policy?.let { canonical(it) }
        if (requested != null && requested != policy) {
            rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
        }
        val accepted = mutableSetOf<String>()
        for (value in operation.policies) {
            operation.checkpoint()
            accepted.add(canonical(value))
        }
        val isUnaccepted = accepted.isNotEmpty() && policy !in accepted
        val isUnspecified = requested == null && accepted.isEmpty()
        if (isUnaccepted || isUnspecified) {
            rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
        }
    }

    internal fun canonical(value: String): String {
        if (value.length > POLICY_CHARACTERS) {
            rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
        }
        val result =
            responseNative(TimestampResponseRejection.INVALID_POLICY) {
                ObjectIdentifier(value).toString()
            }
        if (result.length > POLICY_CHARACTERS) {
            rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
        }
        return result
    }
}
