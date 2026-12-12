package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal class ResponseBinding(
    private val operation: ResponseOperation,
    private val policies: List<String>,
) {
    fun check(
        info: ParsedTstInfo,
        envelope: CmsEnvelope,
        signer: CmsCertificate,
        expected: ExpectedTimestampRequest,
    ) {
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
        policy(policy = info.policy, requestedPolicy = expected.policy)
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
    ) {
        imprint(info, expected.algorithm, expected.copyDigest())
        policy(info.policy, null)
    }

    fun checkEmbeddedCanonicalInput(
        info: ParsedTstInfo,
        input: ByteArray,
    ) {
        operation.checkpoint()
        val algorithm = info.imprint.algorithm
        if (!operation.matchesHash(algorithm, input, info.imprint.digest)) {
            rejectResponse(TimestampResponseRejection.IMPRINT_MISMATCH)
        }
        policy(info.policy, null)
    }

    private fun imprint(
        info: ParsedTstInfo,
        algorithm: TimestampDigestAlgorithm,
        digest: ByteArray,
    ) {
        if (
            info.imprint.algorithm != algorithm ||
                !sameImprint(actual = info.imprint.digest, expected = digest)
        ) {
            rejectResponse(TimestampResponseRejection.IMPRINT_MISMATCH)
        }
    }

    private fun policy(policy: String, requestedPolicy: String?) {
        operation.checkpoint()
        val requested = requestedPolicy?.let { canonical(it) }
        if (requested != null && requested != policy) {
            rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
        }
        val accepted = mutableSetOf<String>()
        for (value in policies) {
            operation.checkpoint()
            accepted.add(canonical(value))
        }
        val isUnaccepted = accepted.isNotEmpty() && policy !in accepted
        val isUnspecified = requested == null && accepted.isEmpty()
        if (isUnaccepted || isUnspecified) {
            rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
        }
    }

    companion object {
        fun canonical(value: String): String {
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
}
