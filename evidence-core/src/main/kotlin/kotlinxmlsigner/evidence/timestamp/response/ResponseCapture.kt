package kotlinxmlsigner.evidence.timestamp.response

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest

internal data class ExpectedTimestampRequest(
    val algorithm: TimestampDigestAlgorithm,
    val digest: ByteArray,
    val policy: String?,
    val nonce: ByteArray?,
    val isCertificateRequested: Boolean,
)

internal data class ResponseInputs(val certificates: List<ByteArray>, val policies: Set<String>)

internal data class ResponseCaptureSettings(
    val limits: TimestampResponseLimits,
    val budget: PairedTimestampBudget?,
    val checkpoint: () -> Unit,
)

internal data class ResponseSnapshot(
    val response: ByteArray,
    val expected: ExpectedTimestampRequest,
    val certificates: List<ByteArray>,
    val policies: List<String>,
)

internal data class ResponseOperation(
    val limits: TimestampResponseLimits,
    val checkpoint: () -> Unit,
    val certificates: List<ByteArray>,
    val expected: ExpectedTimestampRequest?,
    val policies: List<String>,
    val budget: PairedTimestampBudget? = null,
)

internal object ResponseCapture {
    fun capture(
        response: ByteArray,
        request: TimestampRequest,
        inputs: ResponseInputs,
        settings: ResponseCaptureSettings,
    ): ResponseSnapshot {
        val (limits, budget, checkpoint) = settings
        checkpoint()
        if (response.size > limits.maxResponseBytes) {
            rejectResponse(TimestampResponseRejection.INPUT_LIMIT)
        }
        val certificates =
            certificates(
                supplied = inputs.certificates,
                limits = limits.certificates,
                budget = budget,
                checkpoint = checkpoint,
            )
        val policies = policies(inputs.policies, checkpoint)
        val expected =
            ExpectedTimestampRequest(
                algorithm = request.algorithm,
                digest = request.digest,
                policy = request.requestedPolicy,
                nonce = request.nonce,
                isCertificateRequested = request.requestCertificate,
            )
        checkpoint()
        return ResponseSnapshot(
            response = response.copyOf(),
            expected = expected,
            certificates = certificates,
            policies = policies,
        )
    }

    fun certificates(
        supplied: List<ByteArray>,
        limits: TimestampCertificateLimits,
        budget: PairedTimestampBudget? = null,
        checkpoint: () -> Unit,
    ): List<ByteArray> {
        if (supplied.size > limits.maxCertificates) {
            rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
        }
        val references = mutableListOf<ByteArray>()
        var total = 0L
        for (bytes in supplied) {
            checkpoint()
            if (
                references.size >= limits.maxCertificates || bytes.size > limits.maxCertificateBytes
            ) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
            total += bytes.size
            if (total > limits.maxTotalCertificateBytes) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
            budget?.admitCertificate(bytes.size)
            references.add(bytes)
        }
        return references.map { bytes ->
            checkpoint()
            bytes.copyOf()
        }
    }

    fun policies(supplied: Set<String>, checkpoint: () -> Unit): List<String> {
        if (supplied.size > ACCEPTED_POLICIES) {
            rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
        }
        val result = mutableListOf<String>()
        for (policy in supplied) {
            checkpoint()
            if (result.size >= ACCEPTED_POLICIES || policy.length > POLICY_CHARACTERS) {
                rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
            }
            result.add(policy)
        }
        return result
    }
}
