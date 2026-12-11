package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors10 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V091",
                encodedBase64 = TimestampResponseFixtureData.value("V091.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected = TimestampResponseExpected(status = TimestampResponseStatus.GRANTED),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampResponseVector(
                id = "V092",
                encodedBase64 = TimestampResponseFixtureData.value("V092.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected = TimestampResponseExpected(status = TimestampResponseStatus.GRANTED),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampResponseVector(
                id = "V093",
                encodedBase64 = TimestampResponseFixtureData.value("V093.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = true,
                    ),
                expected = TimestampResponseExpected(status = TimestampResponseStatus.GRANTED),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampResponseVector(
                id = "V094",
                encodedBase64 = TimestampResponseFixtureData.value("V094.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected = TimestampResponseExpected(status = TimestampResponseStatus.GRANTED),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
            TimestampResponseVector(
                id = "V095",
                encodedBase64 = TimestampResponseFixtureData.value("V095.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected = TimestampResponseExpected(status = TimestampResponseStatus.GRANTED),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_RESPONSE,
            ),
        )
}
