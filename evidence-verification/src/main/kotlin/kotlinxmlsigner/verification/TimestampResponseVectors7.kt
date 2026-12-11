package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

internal object TimestampResponseVectors7 {
    val values: List<TimestampResponseVector> =
        listOf(
            TimestampResponseVector(
                id = "V061",
                encodedBase64 = TimestampResponseFixtureData.value("V061.response"),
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
                acceptedPolicies = setOf("1.2.3.5"),
            ),
            TimestampResponseVector(
                id = "V062",
                encodedBase64 = TimestampResponseFixtureData.value("V062.response"),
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
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.CERTREQ_MISMATCH,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
            ),
            TimestampResponseVector(
                id = "V063",
                encodedBase64 = TimestampResponseFixtureData.value("V063.response"),
                request =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        policy = null,
                        nonceHex = "80",
                        isCertificateRequested = false,
                    ),
                expected =
                    TimestampResponseExpected(
                        status = TimestampResponseStatus.GRANTED,
                    ),
                kind = TimestampResponseCaseKind.REJECT,
                rejection = TimestampResponseRejection.CERTREQ_MISMATCH,
            ),
            TimestampResponseVector(
                id = "V064",
                encodedBase64 = TimestampResponseFixtureData.value("V064.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V064.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V064.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "INPUT_OWNERSHIP",
            ),
            TimestampResponseVector(
                id = "V065",
                encodedBase64 = TimestampResponseFixtureData.value("V065.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V065.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V065.content"),
                        serialHex = "06",
                        instant = TimestampResponseFixtureData.INSTANT_F005,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F005,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = "80",
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                operation = "OUTPUT_OWNERSHIP",
            ),
            TimestampResponseVector(
                id = "V066",
                encodedBase64 = TimestampResponseFixtureData.value("V066.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V066.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V066.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "RESPONSE_BUDGET",
            ),
            TimestampResponseVector(
                id = "V067",
                encodedBase64 = TimestampResponseFixtureData.value("V067.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V067.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V067.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "CERTIFICATE_BUDGET",
            ),
            TimestampResponseVector(
                id = "V068",
                encodedBase64 = TimestampResponseFixtureData.value("V068.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V068.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V068.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "WORKER_CONCURRENCY",
            ),
            TimestampResponseVector(
                id = "V069",
                encodedBase64 = TimestampResponseFixtureData.value("V069.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V069.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V069.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "PRE_CANCELLATION",
            ),
            TimestampResponseVector(
                id = "V070",
                encodedBase64 = TimestampResponseFixtureData.value("V070.response"),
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
                        tokenBase64 = TimestampResponseFixtureData.value("V070.token"),
                        contentBase64 = TimestampResponseFixtureData.value("V070.content"),
                        serialHex = "02",
                        instant = TimestampResponseFixtureData.INSTANT_F001,
                        fractionalSeconds = TimestampResponseFixtureData.FRACTION_F001,
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digestHex = TS_DIGEST_256,
                        nonceHex = null,
                    ),
                kind = TimestampResponseCaseKind.OPERATION,
                suppliedCertificateBase64 = TimestampResponseCertificates.signerBase64(),
                operation = "WORKER_CANCELLATION",
            ),
        )
}
