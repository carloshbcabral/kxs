package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors8 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V071",
                encodedBase64 = TimestampResponseFixtureData.value("V071.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = RESPONSE_POLICY,
                        nonceHex = "0080",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V071.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V071.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
            TimestampResponseVector(
                id = "V072",
                encodedBase64 = TimestampResponseFixtureData.value("V072.response"),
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
                rejection = TimestampResponseRejection.POLICY_MISMATCH,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                acceptedPolicies = emptySet(),
            ),
            TimestampResponseVector(
                id = "V073",
                encodedBase64 = TimestampResponseFixtureData.value("V073.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V073.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V073.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                operation = "ATTRIBUTE_BUDGET",
            ),
            TimestampResponseVector(
                id = "V074",
                encodedBase64 = TimestampResponseFixtureData.value("V074.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V074.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V074.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                operation = "COMPONENT_BUDGET",
            ),
            TimestampResponseVector(
                id = "V075",
                encodedBase64 = TimestampResponseFixtureData.value("V075.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V075.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V075.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "STRUCTURE_BUDGET",
            ),
            TimestampResponseVector(
                id = "V076",
                encodedBase64 = TimestampResponseFixtureData.value("V076.response"),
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
                rejection = TimestampResponseRejection.ALGORITHM_MISMATCH,
            ),
            TimestampResponseVector(
                id = "V077",
                encodedBase64 = TimestampResponseFixtureData.value("V077.response"),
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
                rejection = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            ),
            TimestampResponseVector(
                id = "V078",
                encodedBase64 = TimestampResponseFixtureData.value("V078.response"),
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
                rejection = TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            ),
            TimestampResponseVector(
                id = "V079",
                encodedBase64 = TimestampResponseFixtureData.value("V079.response"),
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
                rejection = TimestampResponseRejection.UNSUPPORTED_ESS,
            ),
            TimestampResponseVector(
                id = "V080",
                encodedBase64 = TimestampResponseFixtureData.value("V080.response"),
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
                rejection = TimestampResponseRejection.UNSUPPORTED_REVOCATION_INFO,
            ),
        )
}
