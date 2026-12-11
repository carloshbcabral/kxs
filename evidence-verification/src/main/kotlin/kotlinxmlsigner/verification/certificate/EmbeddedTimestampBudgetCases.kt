package kotlinxmlsigner.verification.certificate

import kotlin.coroutines.CoroutineContext
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.TimestampCertificateLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal suspend fun observeTimestampBudgets(
    canonical: ByteArray,
    token: ByteArray,
    certificate: ByteArray,
): List<String> = EmbeddedTimestampBudgetCases(canonical, token, certificate).verify()

private class EmbeddedTimestampBudgetCases(
    private val canonical: ByteArray,
    private val token: ByteArray,
    private val certificate: ByteArray,
) {
    suspend fun verify(): List<String> {
        val atTokenLimit = TimestampResponseLimits(maxTokenBytes = token.size)
        assertAuthenticated(authenticate(atTokenLimit))

        val belowTokenLimit = TimestampResponseLimits(maxTokenBytes = token.size - 1)
        requireRejection(TimestampResponseRejection.TOKEN_LIMIT) {
            authenticate(belowTokenLimit)
        }

        val atCertificateLimits =
            TimestampCertificateLimits(
                maxCertificateBytes = certificate.size,
                maxCertificates = 1,
                maxTotalCertificateBytes = certificate.size,
            )
        val singleCertificate = TimestampResponseLimits(certificates = atCertificateLimits)
        assertAuthenticated(authenticate(singleCertificate))

        val duplicate = listOf(certificate, certificate.copyOf())
        requireRejection(TimestampResponseRejection.CERTIFICATE_LIMIT) {
            authenticate(singleCertificate, certificates = duplicate)
        }

        val pairedCertificates =
            TimestampResponseLimits(
                certificates =
                    TimestampCertificateLimits(
                        maxCertificateBytes = certificate.size,
                        maxCertificates = duplicate.size,
                        maxTotalCertificateBytes = duplicate.sumOf { it.size },
                    ),
            )
        assertAuthenticated(authenticate(pairedCertificates, certificates = duplicate))

        val input = canonical.copyOf()
        val suppliedToken = token.copyOf()
        val suppliedCertificate = certificate.copyOf()
        val policies = linkedSetOf(POLICY)
        val dispatcher =
            SnapshotDispatcher(
                input = input,
                token = suppliedToken,
                certificate = suppliedCertificate,
                policies = policies,
            )
        val result =
            TimestampResponseAuthenticator(workerDispatcher = dispatcher)
                .authenticateEmbedded(
                    tokenDer = suppliedToken,
                    canonicalInput = input,
                    acceptedPolicies = policies,
                    signerCertificates = listOf(suppliedCertificate),
                )
        check(dispatcher.hasObservedSnapshot)
        assertAuthenticated(result)
        return listOf(
            "TOKEN_AT_INCLUSIVE_LIMIT",
            "TOKEN_REJECTED_ONE_BYTE_ABOVE_LIMIT",
            "SIGNER_AT_INDIVIDUAL_AND_AGGREGATE_CERTIFICATE_LIMITS",
            "REPEATED_CERTIFICATE_COUNTS_TOWARD_CONFIGURED_LIMIT",
            "EXACT_DUPLICATE_SIGNER_SUCCEEDS_WITHIN_BOTH_BUDGETS",
            "INPUTS_ARE_CAPTURED_BEFORE_WORKER_DISPATCH",
        )
    }

    private suspend fun authenticate(
        limits: TimestampResponseLimits,
        certificates: List<ByteArray> = listOf(certificate),
    ): AuthenticatedEmbeddedTimestamp =
        TimestampResponseAuthenticator(limits = limits)
            .authenticateEmbedded(
                tokenDer = token,
                canonicalInput = canonical,
                acceptedPolicies = setOf(POLICY),
                signerCertificates = certificates,
            )

    private fun assertAuthenticated(result: AuthenticatedEmbeddedTimestamp) {
        check(result.tokenDer.contentEquals(token))
        check(result.signerCertificateDer.contentEquals(certificate))
        check(result.policy == POLICY)
        check(result.generationTime.instant == Instant.parse("2026-11-21T13:16:42Z"))
    }

    private companion object {
        const val POLICY = "1.2.3.4"
    }
}

private class SnapshotDispatcher(
    private val input: ByteArray,
    private val token: ByteArray,
    private val certificate: ByteArray,
    private val policies: MutableSet<String>,
    private val worker: CoroutineDispatcher = Dispatchers.Default,
) : CoroutineDispatcher() {
    var hasObservedSnapshot: Boolean = false
        private set

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        input.fill(0)
        token.fill(0)
        certificate.fill(0)
        policies.clear()
        hasObservedSnapshot = true
        worker.dispatch(context, block)
    }
}

private suspend fun requireRejection(
    expected: TimestampResponseRejection,
    operation: suspend () -> Unit,
) {
    try {
        operation()
        error("Expected $expected")
    } catch (failure: TimestampResponseException) {
        check(failure.reason == expected)
    }
}
