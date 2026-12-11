package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors6 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V051",
                encodedBase64 = TimestampResponseFixtureData.value("V051.response"),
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
                rejection = TimestampResponseRejection.UNSUPPORTED_SIGNED_ATTRIBUTE,
            ),
            TimestampResponseVector(
                id = "V052",
                encodedBase64 = TimestampResponseFixtureData.value("V052.response"),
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
                rejection = TimestampResponseRejection.INVALID_SIGNATURE,
            ),
            TimestampResponseVector(
                id = "V053",
                encodedBase64 = TimestampResponseFixtureData.value("V053.response"),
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
                rejection = TimestampResponseRejection.INVALID_SIGNATURE,
            ),
            TimestampResponseVector(
                id = "V054",
                encodedBase64 = TimestampResponseFixtureData.value("V054.response"),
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
                rejection = TimestampResponseRejection.IMPRINT_MISMATCH,
            ),
            TimestampResponseVector(
                id = "V055",
                encodedBase64 = TimestampResponseFixtureData.value("V055.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex =
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                        policy = null,
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.IMPRINT_MISMATCH,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V056",
                encodedBase64 = TimestampResponseFixtureData.value("V056.response"),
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
                rejection = TimestampResponseRejection.IMPRINT_MISMATCH,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V057",
                encodedBase64 = TimestampResponseFixtureData.value("V057.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.NONCE_MISMATCH,
            ),
            TimestampResponseVector(
                id = "V058",
                encodedBase64 = TimestampResponseFixtureData.value("V058.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = "7f",
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.NONCE_MISMATCH,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V059",
                encodedBase64 = TimestampResponseFixtureData.value("V059.response"),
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
                rejection = TimestampResponseRejection.POLICY_MISMATCH,
            ),
            TimestampResponseVector(
                id = "V060",
                encodedBase64 = TimestampResponseFixtureData.value("V060.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = "0.39.0",
                        nonceHex = null,
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.POLICY_MISMATCH,
            ),
        )
}
