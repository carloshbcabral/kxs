package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors1 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V001",
                encodedBase64 = TimestampResponseFixtureData.value("V001.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V001.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V001.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V002",
                encodedBase64 = TimestampResponseFixtureData.value("V002.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_384,
                        digestHex = TS_DIGEST_384,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V002.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V002.content"),
                        serialHex = "03",
                        instant = TimestampResponseFixtureData.INSTANT_F002,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F002,
                        algorithm = TimestampDigestAlgorithm.SHA_384,
                        digestHex = TS_DIGEST_384,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V003",
                encodedBase64 = TimestampResponseFixtureData.value("V003.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_512,
                        digestHex = TS_DIGEST_512,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V003.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V003.content"),
                        serialHex = "04",
                        instant = TimestampResponseFixtureData.INSTANT_F003,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F003,
                        algorithm = TimestampDigestAlgorithm.SHA_512,
                        digestHex = TS_DIGEST_512,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V004",
                encodedBase64 = TimestampResponseFixtureData.value("V004.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = "00",
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V004.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V004.content"),
                        serialHex = "05",
                        instant = TimestampResponseFixtureData.INSTANT_F004,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F004,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "00",
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V005",
                encodedBase64 = TimestampResponseFixtureData.value("V005.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V005.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V005.content"),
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
                id = "V006",
                encodedBase64 = TimestampResponseFixtureData.value("V006.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V006.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V006.content"),
                        serialHex = "07",
                        instant = TimestampResponseFixtureData.INSTANT_F006,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F006,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
            TimestampResponseVector(
                id = "V007",
                encodedBase64 = TimestampResponseFixtureData.value("V007.response"),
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
                        status = TimestampResponseStatus.GRANTED_WITH_MODIFICATIONS,
                        tokenBase64 = TimestampResponseFixtureData.value("V007.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V007.content"),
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
                id = "V008",
                encodedBase64 = TimestampResponseFixtureData.value("V008.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V008.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V008.content"),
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
                id = "V009",
                encodedBase64 = TimestampResponseFixtureData.value("V009.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex =
                            "301e301c301a30183016301430123010300e300c300a30083006300430020500",
                        policy = RESPONSE_POLICY,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                        tokenBase64 = TimestampResponseFixtureData.value("V009.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V009.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex =
                            "301e301c301a30183016301430123010300e300c300a30083006300430020500",
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
            TimestampResponseVector(
                id = "V010",
                encodedBase64 = TimestampResponseFixtureData.value("V010.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V010.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V010.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.AUTHENTICATED,
            ),
        )
}
