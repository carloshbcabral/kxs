package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampFailureInfo
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors2 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V011",
                encodedBase64 = TimestampResponseFixtureData.value("V011.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V011.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V011.content"),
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
                id = "V012",
                encodedBase64 = TimestampResponseFixtureData.value("V012.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V012.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V012.content"),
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
                id = "V013",
                encodedBase64 = TimestampResponseFixtureData.value("V013.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V013.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V013.content"),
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
                id = "V014",
                encodedBase64 = TimestampResponseFixtureData.value("V014.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V014.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V014.content"),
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
                id = "V015",
                encodedBase64 = TimestampResponseFixtureData.value("V015.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V015.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V015.content"),
                        serialHex = "ffffffffffffffffffffffffffffffffffffffff",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
            TimestampResponseVector(
                id = "V016",
                encodedBase64 = TimestampResponseFixtureData.value("V016.response"),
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
                        status = TimestampResponseStatus.REJECTION,
                        failures = setOf(TimestampFailureInfo.BAD_ALGORITHM),
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
            ),
            TimestampResponseVector(
                id = "V017",
                encodedBase64 = TimestampResponseFixtureData.value("V017.response"),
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
                        status = TimestampResponseStatus.WAITING,
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
            ),
            TimestampResponseVector(
                id = "V018",
                encodedBase64 = TimestampResponseFixtureData.value("V018.response"),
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
                        status = TimestampResponseStatus.REVOCATION_WARNING,
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
            ),
            TimestampResponseVector(
                id = "V019",
                encodedBase64 = TimestampResponseFixtureData.value("V019.response"),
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
                        status = TimestampResponseStatus.REVOCATION_NOTIFICATION,
                    ),
                kind = TimestampResponseCaseKind.REMOTE,
            ),
            TimestampResponseVector(
                id = "V020",
                encodedBase64 = TimestampResponseFixtureData.value("V020.response"),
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
        )
}
