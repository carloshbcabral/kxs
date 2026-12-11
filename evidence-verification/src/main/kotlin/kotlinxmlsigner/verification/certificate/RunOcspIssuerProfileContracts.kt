package kotlinxmlsigner.verification.certificate

import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OfflineCertificatePathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspPolicy
import kotlinxmlsigner.evidence.certificate.OfflineOcspResponseAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspStatus
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed

private const val MATRIX = "ocsp-issuer-profiles-v1"
private const val MANIFEST_SHA256 =
    "aff1b1a7f6efb7e2f395f986cdaba71730906b6fde77ee6332b52dd06c51306f"
private const val MEMBER_COUNT = 15
private const val MEMBER_LIMIT = 8192
private val evaluationTime = Instant.parse("2026-11-29T09:04:15Z")

internal object RunOcspIssuerProfileContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2 && arguments[1] == MANIFEST_SHA256) {
            "OCSP issuer profile corpus selector differs."
        }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        check(!Files.isSymbolicLink(root))
        val files =
            loadCorpus(
                root = root,
                expectedManifest = MANIFEST_SHA256,
                memberCount = MEMBER_COUNT,
                memberLimit = MEMBER_LIMIT,
            )
        Files.list(root).use { paths ->
            check(
                paths.toList().map { it.fileName.toString() }.toSet() ==
                    files.keys + "PUBLIC-CORPUS.tsv",
            )
        }
        val probe = OcspIssuerProfiles(files)
        val rows = (probe.ocspCases() + probe.pathCases()).joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$rows]}""",
        )
    }
}

private class OcspIssuerProfiles(private val files: Map<String, ByteArray>) {
    private val ocsp = OfflineOcspResponseAssessor()
    private val path = OfflineCertificatePathAssessor()

    suspend fun ocspCases(): List<String> =
        listOf(
                "GOOD",
                "GOOD",
                "UNKNOWN",
                "REVOKED",
                "RESPONDER_MISMATCH",
                "RESPONDER_UNAUTHORIZED",
                "RESPONDER_UNAUTHORIZED",
                "UNSUPPORTED_ALGORITHM",
                "UNSUPPORTED_ALGORITHM",
            )
            .mapIndexed { index, expected ->
                val id = "OIC" + (index + 1).toString().padStart(3, '0')
                val prefix = if (index == 8) "EC" else ""
                val result =
                    ocsp.assess(
                        responseDer = file("$id.der"),
                        targetCertificateDer = file(prefix + "TARGET.der"),
                        issuerCertificateDer = file(prefix + "ISSUER.der"),
                        policy = OfflineOcspPolicy(evaluationTime, 30.minutes),
                    )
                val observed =
                    when (result) {
                        is OfflineOcspResult.Applicable -> {
                            check(
                                result.producedAt == evaluationTime &&
                                    result.evaluationTime == evaluationTime,
                            )
                            if (result.status == OfflineOcspStatus.REVOKED) {
                                check(result.nextUpdate == null && result.revocationReasonCode == 4)
                                check(checkNotNull(result.revocationTime) <= result.thisUpdate)
                            } else {
                                check(checkNotNull(result.nextUpdate) > evaluationTime)
                                check(
                                    result.revocationTime == null &&
                                        result.revocationReasonCode == null,
                                )
                            }
                            result.status.name
                        }
                        is OfflineOcspResult.Rejected -> {
                            result.reason.name
                        }
                        is OfflineOcspResult.Unavailable -> {
                            result.reason.name
                        }
                    }
                row(id, observed, expected)
            }

    suspend fun pathCases(): List<String> {
        val leaf = file("NESTED.der")
        val anchor = file("ISSUER.der")
        val chain =
            path.assess(
                expectedLeafCertificateDer = leaf,
                orderedPath = listOf(leaf, file("SUBCA.der")),
                explicitAnchors = listOf(anchor),
                validationTime = evaluationTime,
            )
        check(
            chain.path == OfflinePathStatus.PATH_ACCEPTED &&
                chain.revocation == OfflineUnassessed.NOT_ASSESSED,
        )
        check(checkNotNull(chain.acceptedAnchorDer).contentEquals(anchor))
        check(
            chain.validationTime == evaluationTime &&
                checkNotNull(chain.expectedLeafCertificateDer).contentEquals(leaf),
        )
        val incomplete =
            path.assess(
                expectedLeafCertificateDer = leaf,
                orderedPath = listOf(leaf),
                explicitAnchors = listOf(anchor),
                validationTime = evaluationTime,
            )
        check(
            incomplete.path == OfflinePathStatus.UNRESOLVED_ISSUER &&
                incomplete.acceptedAnchorDer == null,
        )
        return listOf(
            row(
                id = "OIC010",
                observed = "PATH_VALID_NESTED_CERTIFICATE_CHAIN",
                expected = "PATH_VALID_NESTED_CERTIFICATE_CHAIN",
            ),
            row(
                id = "OIC011",
                observed = "PATH_UNRESOLVED_ISSUER_WITHOUT_INTERMEDIATE",
                expected = "PATH_UNRESOLVED_ISSUER_WITHOUT_INTERMEDIATE",
            ),
        )
    }

    private fun file(name: String): ByteArray = files.getValue(name)
}

private fun row(id: String, observed: String, expected: String): String {
    check(observed == expected) { "$id expected $expected but observed $observed" }
    return """{"id":"$id","status":"PASS","observation":"$observed"}"""
}
