package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampAttributeLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampCertificateLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits

internal suspend fun responseBudgetReject(
    vector: TimestampResponseVector,
    limits: TimestampResponseLimits,
    reason: TimestampResponseRejection,
): Unit {
    val result = responseExpectFailure(vector.id, reason) { responseAuthenticate(vector, limits) }
    check(result.status == TS_PASS) { "Reduced response budget was not enforced." }
}

internal object TimestampResponseBudgetChecks {
    suspend fun responseBoundary(vector: TimestampResponseVector): Unit {
        val exact = responseBytes(vector.encodedBase64).size
        responseAssertAuth(
            responseAuthenticate(vector, TimestampResponseLimits(maxResponseBytes = exact)),
            vector,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(maxResponseBytes = exact - 1),
            TimestampResponseRejection.INPUT_LIMIT,
        )
        val worker = ResponseProbeWorker()
        val result =
            responseExpectFailure(vector.id, TimestampResponseRejection.INPUT_LIMIT) {
                TimestampResponseAuthenticator(workerDispatcher = worker)
                    .authenticate(
                        encodedResponse = ByteArray(131_073),
                        expectedRequest = timestampModel(vector.request),
                        acceptedPolicies = vector.acceptedPolicies,
                    )
            }
        check(result.status == TS_PASS && worker.calls == 0) {
            "Oversize response reached the worker."
        }
    }

    suspend fun certificateBoundary(vector: TimestampResponseVector): Unit {
        val signer = TimestampResponseCertificates.signer()
        val exact = signer.size
        val individual =
            TimestampResponseLimits(
                certificates = TimestampCertificateLimits(maxCertificateBytes = exact),
            )
        responseAssertAuth(responseAuthenticate(vector, individual), vector)
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                certificates = TimestampCertificateLimits(maxCertificateBytes = exact - 1),
            ),
            TimestampResponseRejection.CERTIFICATE_LIMIT,
        )
        responseAssertAuth(
            responseAuthenticate(
                vector,
                TimestampResponseLimits(
                    certificates = TimestampCertificateLimits(maxTotalCertificateBytes = exact),
                ),
            ),
            vector,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                certificates = TimestampCertificateLimits(maxTotalCertificateBytes = exact - 1),
            ),
            TimestampResponseRejection.CERTIFICATE_LIMIT,
        )
        val candidates = listOf(signer) + List(7) { TimestampResponseCertificates.unrelated() }
        val authenticator = TimestampResponseAuthenticator()
        val actual =
            authenticator.authenticate(
                encodedResponse = responseBytes(vector.encodedBase64),
                expectedRequest = timestampModel(vector.request),
                signerCertificates = candidates,
                acceptedPolicies = vector.acceptedPolicies,
            )
        responseAssertAuth(actual, vector)
        val result =
            responseExpectFailure(vector.id, TimestampResponseRejection.CERTIFICATE_LIMIT) {
                authenticator.authenticate(
                    encodedResponse = responseBytes(vector.encodedBase64),
                    expectedRequest = timestampModel(vector.request),
                    signerCertificates = candidates + TimestampResponseCertificates.unrelated(),
                    acceptedPolicies = vector.acceptedPolicies,
                )
            }
        check(result.status == TS_PASS) { "Ninth certificate was not rejected." }
    }

    suspend fun attributes(vector: TimestampResponseVector): Unit {
        responseAssertAuth(
            responseAuthenticate(
                vector,
                TimestampResponseLimits(
                    attributes =
                        TimestampAttributeLimits(maxSignedAttributes = 4, maxAttributeValues = 1),
                ),
            ),
            vector,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                attributes = TimestampAttributeLimits(maxSignedAttributes = 3),
            ),
            TimestampResponseRejection.ATTRIBUTE_LIMIT,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                attributes = TimestampAttributeLimits(maxAttributeValues = 0),
            ),
            TimestampResponseRejection.ATTRIBUTE_LIMIT,
        )
    }

    suspend fun components(vector: TimestampResponseVector): Unit {
        val tokenSize = responseBytes(checkNotNull(vector.expected.tokenBase64)).size
        val contentSize = responseBytes(checkNotNull(vector.expected.contentBase64)).size
        responseAssertAuth(
            responseAuthenticate(
                vector,
                TimestampResponseLimits(
                    maxTokenBytes = tokenSize,
                    maxTstInfoBytes = contentSize,
                ),
            ),
            vector,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(maxTokenBytes = tokenSize - 1),
            TimestampResponseRejection.TOKEN_LIMIT,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(maxTstInfoBytes = contentSize - 1),
            TimestampResponseRejection.TSTINFO_LIMIT,
        )
    }

    suspend fun structure(vector: TimestampResponseVector): Unit {
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                structure = TimestampStructureLimits(maxDepth = 0),
            ),
            TimestampResponseRejection.DEPTH_LIMIT,
        )
        responseBudgetReject(
            vector,
            TimestampResponseLimits(
                structure = TimestampStructureLimits(maxNodes = 0),
            ),
            TimestampResponseRejection.NODE_LIMIT,
        )
        val result =
            responseExpectFailure(vector.id, TimestampResponseRejection.DEPTH_LIMIT) {
                TimestampResponseAuthenticator()
                    .authenticate(
                        encodedResponse = responseBytes(TimestampResponseFixtureData.NESTED_33),
                        expectedRequest = timestampModel(vector.request),
                        acceptedPolicies = vector.acceptedPolicies,
                    )
            }
        check(result.status == TS_PASS) { "Native nested structure exceeded the depth budget." }
    }
}
