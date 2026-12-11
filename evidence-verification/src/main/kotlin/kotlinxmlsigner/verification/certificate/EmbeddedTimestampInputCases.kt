package kotlinxmlsigner.verification.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

private const val CANONICAL_INPUT_LIMIT_BYTES: Int = 8_388_608

internal suspend fun observeEmbeddedTimestampInputs(
    canonical: ByteArray,
    token: ByteArray,
    certificate: ByteArray,
): List<String> = EmbeddedTimestampInputCases(canonical, token, certificate).observe()

private class EmbeddedTimestampInputCases(
    private val canonical: ByteArray,
    private val token: ByteArray,
    private val certificate: ByteArray,
) {
    private val authenticator = TimestampResponseAuthenticator()
    private val expectedPolicy = "1.2.3.4"

    suspend fun observe(): List<String> {
        checkAcceptedCopies()

        expectRejection(TimestampResponseRejection.IMPRINT_MISMATCH) {
            authenticate(input = "<DifferentDocument/>".encodeToByteArray())
        }

        expectRejection(TimestampResponseRejection.POLICY_MISMATCH) {
            authenticate(policies = emptySet())
        }

        expectRejection(TimestampResponseRejection.POLICY_MISMATCH) {
            authenticate(policies = setOf("1.2.3.5"))
        }

        expectRejection(TimestampResponseRejection.INPUT_LIMIT) {
            authenticate(input = ByteArray(CANONICAL_INPUT_LIMIT_BYTES + 1))
        }
        return listOf(
            "EXACT_TOKEN_AND_DETACHED_OUTPUTS",
            "DIFFERENT_ORDINARY_DOCUMENT_REJECTED",
            "EMPTY_ACCEPTED_POLICIES_REJECTED",
            "DIFFERENT_ACCEPTED_POLICY_REJECTED",
            "CANONICAL_INPUT_LIMIT_PLUS_ONE_REJECTED",
        )
    }

    private suspend fun checkAcceptedCopies() {
        val suppliedToken = token.copyOf()
        val suppliedCertificate = certificate.copyOf()
        val result =
            authenticator.authenticateEmbedded(
                tokenDer = suppliedToken,
                canonicalInput = canonical,
                acceptedPolicies = setOf(expectedPolicy),
                signerCertificates = listOf(suppliedCertificate),
            )
        suppliedToken.fill(0)
        suppliedCertificate.fill(0)
        result.tokenDer.fill(0)
        result.signerCertificateDer.fill(0)
        check(result.policy == expectedPolicy)
        check(result.generationTime.instant == Instant.parse("2026-11-21T13:16:42Z"))
        check(result.tokenDer.contentEquals(token))
        check(result.signerCertificateDer.contentEquals(certificate))
    }

    private suspend fun authenticate(
        input: ByteArray = canonical,
        policies: Set<String> = setOf(expectedPolicy),
    ) =
        authenticator.authenticateEmbedded(
            tokenDer = token,
            canonicalInput = input,
            acceptedPolicies = policies,
            signerCertificates = listOf(certificate),
        )

    private suspend fun expectRejection(
        expected: TimestampResponseRejection,
        block: suspend () -> Unit,
    ) {
        try {
            block()
            error("Expected $expected")
        } catch (failure: TimestampResponseException) {
            check(failure.reason == expected)
        }
    }
}
