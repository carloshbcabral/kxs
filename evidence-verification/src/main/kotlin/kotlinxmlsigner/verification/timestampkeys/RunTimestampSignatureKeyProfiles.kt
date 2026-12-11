package kotlinxmlsigner.verification.timestampkeys

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampAssessment
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.verification.certificate.loadCorpus

private const val POLICY = "1.2.3.4.1"
private const val MATRIX = "timestamp-signature-key-profiles-v1"
private const val AUTHENTICATED_UNTRUSTED = "AUTHENTICATED_UNTRUSTED"
private const val DISALLOWED_KEY = "DISALLOWED_KEY"
private const val LIMIT = 8192
private const val MEMBER_COUNT = 15
private const val MANIFEST_SHA256 =
    "6fea8517ce2e3c671f9f0d88f52546bded1d1cbf74f5535973fe3933294523b1"

internal object RunTimestampSignatureKeyProfiles {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2 && arguments[1] == MANIFEST_SHA256) {
            "Timestamp signature corpus selector differs."
        }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        check(!Files.isSymbolicLink(root)) { "Symbolic public corpus is not accepted." }
        val corpus =
            loadCorpus(
                root = root,
                expectedManifest = MANIFEST_SHA256,
                memberCount = MEMBER_COUNT,
                memberLimit = LIMIT,
            )
        Files.list(root).use { paths ->
            val names = paths.toList().map { it.fileName.toString() }.toSet()
            check(names == corpus.keys + "PUBLIC-CORPUS.tsv") {
                "Timestamp signature corpus inventory differs."
            }
        }
        val expected =
            listOf(
                AUTHENTICATED_UNTRUSTED,
                AUTHENTICATED_UNTRUSTED,
                DISALLOWED_KEY,
                DISALLOWED_KEY,
                DISALLOWED_KEY,
            )
        val ids = expected.indices.map { "TSKC" + (it + 1).toString().padStart(3, '0') }
        val authenticator = TimestampResponseAuthenticator()
        val entries = ids.mapIndexed { index, id ->
            val observation =
                evaluate(
                    authenticator = authenticator,
                    corpus = corpus,
                    id = id,
                    externalCertificate = index == 1,
                )
            check(observation == expected[index]) {
                "$id expected ${expected[index]} but observed $observation"
            }
            """{"id":"$id","status":"PASS","observation":"$observation"}"""
        }
        val rows = entries.joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$rows]}""",
        )
    }
}

private suspend fun evaluate(
    authenticator: TimestampResponseAuthenticator,
    corpus: Map<String, ByteArray>,
    id: String,
    externalCertificate: Boolean,
): String {
    val request = TimestampRequestCodec().decode(corpus.getValue("${id}_REQUEST.der"))
    val response = corpus.getValue("${id}_RESPONSE.der")
    val certificate = corpus.getValue("${id}_CERTIFICATE.der")
    val expectedImprint =
        MessageDigest.getInstance("SHA-256")
            .digest("KotlinXmlSigner synthetic RFC3161 key profile choices".encodeToByteArray())
    check(request.algorithm == TimestampDigestAlgorithm.SHA_256)
    check(request.requestedPolicy == POLICY && request.nonce == null)
    check(
        request.requestCertificate != externalCertificate &&
            request.digest.contentEquals(expectedImprint),
    )
    val signer = if (externalCertificate) listOf(certificate) else emptyList()
    val result =
        try {
            authenticator.authenticate(
                encodedResponse = response,
                expectedRequest = request,
                signerCertificates = signer,
                acceptedPolicies = setOf(POLICY),
            )
        } catch (failure: TimestampResponseException) {
            return failure.reason.name
        }
    check(result is AuthenticatedTimestampResponse)
    check(
        result.responseDer.contentEquals(response) &&
            result.signerCertificateDer.contentEquals(certificate),
    )
    check(
        result.policy == POLICY &&
            result.digest.contentEquals(expectedImprint) &&
            result.nonce == null,
    )
    check(result.pathAssessment == TimestampAssessment.NOT_ASSESSED)
    check(result.revocationAssessment == TimestampAssessment.NOT_ASSESSED)
    check(result.timeAssessment == TimestampAssessment.NOT_ASSESSED)
    return AUTHENTICATED_UNTRUSTED
}
