package kotlinxmlsigner.verification.certificate

import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val DIGEST_BYTES = 32
private const val POLICY = "1.2.3.4"
private const val FRACTION = "1234567891234"
private const val NONCE_HIGH_BIT: Byte = -128
private val callerTime = Instant.parse("2026-06-01T00:00:00Z")
private val projectedTime = Instant.parse("2026-10-28T18:35:17.123456789Z")

internal suspend fun observePublicPathBounds(
    publicFiles: Map<String, ByteArray>,
    fractionResponse: ByteArray,
    fractionCertificate: ByteArray,
    wireCases: Map<String, ByteArray>,
): List<String> {
    val leaf = publicFiles.getValue("N_TSA.der")
    val anchor = publicFiles.getValue("N_ROOT.der")
    val assessor = OfflineTimestampPathAssessor()
    val response = authenticateBounds(publicFiles.getValue("N_TSA.response"), listOf(leaf))
    val rows = mutableListOf<String>()
    for (case in countAndSizeCases(leaf, anchor)) {
        val actual =
            assessor.assess(
                authenticated = response,
                orderedPath = case.path,
                explicitAnchors = case.anchors,
                validationTime = callerTime,
            )
        check(actual.path == case.expected)
        rows.add("${case.id}\t${actual.path}")
    }
    rows.add(
        observeFraction(
            assessor = assessor,
            response = fractionResponse,
            certificate = fractionCertificate,
        ),
    )
    for (case in wireLimitCases(leaf, wireCases)) {
        val actual =
            assessor.assess(
                authenticated = response,
                orderedPath = case.path,
                explicitAnchors = case.anchors,
                validationTime = callerTime,
            )
        check(actual.path == case.expected)
        check(actual.acceptedAnchorDer == null && !actual.isTrustedEvidence)
        rows.add("${case.id}\t${actual.path}")
    }
    rows.addAll(
        observeExplicitAnchor(
            assessor = assessor,
            response = response,
            path = listOf(leaf, publicFiles.getValue("N_INTER.der")),
            anchor = anchor,
        ),
    )
    return rows
}

private suspend fun observeFraction(
    assessor: OfflineTimestampPathAssessor,
    response: ByteArray,
    certificate: ByteArray,
): String {
    check(certificate.isNotEmpty())
    val authenticated = authenticateBounds(response, emptyList(), byteArrayOf(NONCE_HIGH_BIT))
    check(authenticated.signerCertificateDer.contentEquals(certificate))
    check(authenticated.generationTime.instant == projectedTime)
    check(authenticated.generationTime.fractionalSeconds == FRACTION)
    val result =
        assessor.assess(
            authenticated = authenticated,
            orderedPath = listOf(authenticated.signerCertificateDer),
            explicitAnchors = emptyList(),
            validationTime = callerTime,
        )
    check(result.path == OfflinePathStatus.NO_ANCHORS)
    check(result.validationTime == callerTime && result.generationTimeProjection == projectedTime)
    check(
        result.generationTimeFraction == FRACTION &&
            result.responseDer.contentEquals(authenticated.responseDer),
    )
    check(!result.isTrustedEvidence && !result.isXadesTimestampEligible)
    return "P070.generation-fraction\tEXACT_FRACTION_AND_CALLER_DATE_PRESERVED"
}

private suspend fun observeExplicitAnchor(
    assessor: OfflineTimestampPathAssessor,
    response: AuthenticatedTimestampResponse,
    path: List<ByteArray>,
    anchor: ByteArray,
): List<String> {
    val certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(anchor.inputStream())
            as X509Certificate
    val manager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    manager.init(null as KeyStore?)
    val issuers =
        manager.trustManagers.filterIsInstance<X509TrustManager>().flatMap { managerEntry ->
            managerEntry.acceptedIssuers.asList()
        }
    check(issuers.isNotEmpty())
    check(
        issuers.none { issuer ->
            issuer.encoded.contentEquals(anchor) ||
                issuer.publicKey.encoded.contentEquals(certificate.publicKey.encoded)
        },
    )
    val omitted =
        assessor.assess(
            authenticated = response,
            orderedPath = path,
            explicitAnchors = emptyList(),
            validationTime = callerTime,
        )
    check(omitted.path == OfflinePathStatus.NO_ANCHORS && omitted.acceptedAnchorDer == null)
    val supplied =
        assessor.assess(
            authenticated = response,
            orderedPath = path,
            explicitAnchors = listOf(anchor),
            validationTime = callerTime,
        )
    check(supplied.path == OfflinePathStatus.PATH_ACCEPTED)
    check(checkNotNull(supplied.acceptedAnchorDer).contentEquals(anchor))
    check(!supplied.isTrustedEvidence && !supplied.isXadesTimestampEligible)
    return listOf(
        "P066.omitted-anchor\t${omitted.path}",
        "P066.synthetic-anchor-absent-from-default-store\t${supplied.path}",
    )
}

private suspend fun authenticateBounds(
    response: ByteArray,
    signerCertificates: List<ByteArray>,
    nonce: ByteArray? = null,
): AuthenticatedTimestampResponse =
    TimestampResponseAuthenticator()
        .authenticate(
            encodedResponse = response,
            expectedRequest =
                TimestampRequest(
                    algorithm = TimestampDigestAlgorithm.SHA_256,
                    digest = ByteArray(DIGEST_BYTES),
                    requestedPolicy = POLICY,
                    nonce = nonce,
                    requestCertificate = nonce != null,
                ),
            signerCertificates = signerCertificates,
            acceptedPolicies = setOf(POLICY),
        ) as AuthenticatedTimestampResponse

private fun wireLimitCases(
    leaf: ByteArray,
    assets: Map<String, ByteArray>,
): List<PublicPathBoundsCase> {
    val path = listOf(leaf)
    return listOf(
        PublicPathBoundsCase(
            id = "P055.depth-32",
            path = path,
            anchors = listOf(assets.getValue("DEPTH_AT.der")),
            expected = OfflinePathStatus.INVALID_CERTIFICATE,
        ),
        PublicPathBoundsCase(
            id = "P055.depth-33",
            path = path,
            anchors = listOf(assets.getValue("DEPTH_OVER.der")),
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
        PublicPathBoundsCase(
            id = "P055.nodes-4096",
            path = path,
            anchors = listOf(assets.getValue("NODES_AT.der")),
            expected = OfflinePathStatus.INVALID_CERTIFICATE,
        ),
        PublicPathBoundsCase(
            id = "P055.nodes-4097",
            path = path,
            anchors = listOf(assets.getValue("NODES_OVER.der")),
            expected = OfflinePathStatus.INPUT_LIMIT,
        ),
    )
}
