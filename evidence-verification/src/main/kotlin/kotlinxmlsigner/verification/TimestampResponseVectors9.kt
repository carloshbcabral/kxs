package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors9 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V081",
                encodedBase64 = TimestampResponseFixtureData.value("V081.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.REJECTION,
                        messages = listOf("\uFFFD"),
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V082",
                encodedBase64 = TimestampResponseFixtureData.value("V082.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_DER,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V083",
                encodedBase64 = TimestampResponseFixtureData.value("V083.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V083.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V083.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                        hasUnassessedExtension = true,
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
            TimestampResponseVector(
                id = "V084",
                encodedBase64 = TimestampResponseFixtureData.value("V084.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION,
            ),
            TimestampResponseVector(
                id = "V085",
                encodedBase64 = TimestampResponseFixtureData.value("V085.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.REJECTION,
                        messages = listOf("\uFFFD".repeat(n = 1_000)),
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V086",
                encodedBase64 = TimestampResponseFixtureData.value("V086.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.STATUS_LIMIT,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V087",
                encodedBase64 = TimestampResponseFixtureData.value("V087.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.DISALLOWED_KEY,
            ),
            TimestampResponseVector(
                id = "V088",
                encodedBase64 = TimestampResponseFixtureData.value("V088.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_DER,
            ),
            TimestampResponseVector(
                id = "V089",
                encodedBase64 = TimestampResponseFixtureData.value("V089.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
            ),
            TimestampResponseVector(
                id = "V090",
                encodedBase64 = TimestampResponseFixtureData.value("V090.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.INVALID_TSA_PURPOSE,
            ),
        )
}
