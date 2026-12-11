package kotlinxmlsigner.qualification.soap

import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSoapPinnedCertificateVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier

private const val TOKEN_URI = "#certificate"
private const val ID_DIGITS = 3

private val expectedRows =
    listOf(
        "str-wsu-id",
        "str-x509-type",
        "ref-omitted-type",
        "str-different-type",
        "ref-different-type",
        "ref-omitted-uri",
        "str-no-reference",
        "signature-no-keyinfo",
        "token-different-encoding",
        "ref-unavailable-token",
        "ref-uri-at-limit",
        "ref-uri-over-configured-limit",
    )

private val fixtureNames =
    listOf("current.der", "soap12-bound.xml") +
        expectedRows.takeWhile { !it.startsWith("ref-uri-") }.map { "$it.xml" }

internal object SoapTokenSelectionProbe {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val supplied = args.map(::File)
        require(supplied.map(File::getName) == fixtureNames) {
            "Expected the exact ordered synthetic fixtures."
        }
        val fixtures = fixtureNames.zip(supplied).toMap()
        val cert = certificate(fixtures.getValue("current.der"))
        var position = 0
        val cases =
            Cases(fixtures = fixtures, cert = cert) { observation ->
                check(expectedRows.getOrNull(position) == observation)
                position++
                System.out.println(
                    "ST" + position.toString().padStart(length = ID_DIGITS, padChar = '0'),
                )
            }
        cases.assertCompatibleMetadata()
        cases.assertMetadataRejections()
        cases.assertUriLimit()
        check(position == expectedRows.size)
    }
}

private class Cases(
    private val fixtures: Map<String, File>,
    private val cert: X509Certificate,
    private val pass: (String) -> Unit,
) {
    private val verifier = XmlSoapSignatureVerifier()

    suspend fun assertCompatibleMetadata() {
        for (name in listOf("str-wsu-id", "str-x509-type", "ref-omitted-type")) {
            assertAuthenticated(verify(name), cert)
            pass(name)
        }
    }

    suspend fun assertMetadataRejections() {
        val malformed =
            listOf(
                "str-different-type",
                "ref-different-type",
                "ref-omitted-uri",
                "str-no-reference",
                "signature-no-keyinfo",
                "token-different-encoding",
            )
        for (name in malformed) {
            val reason = assertNoParts(verify(name))
            check(
                reason is XmlSignatureFailure.Signature &&
                    reason.reason == XmlSignatureRejection.STRUCTURE,
            )
            pass(name)
        }
        val lookup = "ref-unavailable-token"
        val reason = assertNoParts(verify(lookup))
        check(
            reason is XmlSignatureFailure.Signature &&
                reason.reason == XmlSignatureRejection.SIGNING_CERTIFICATE_MISMATCH,
        )
        pass(lookup)
    }

    suspend fun assertUriLimit() {
        val exact =
            XmlSoapSignatureVerifier(
                referenceLimits = XmlSignatureReferenceLimits(maxUriUtf8Bytes = TOKEN_URI.length),
            )
        val smaller =
            XmlSoapSignatureVerifier(
                referenceLimits =
                    XmlSignatureReferenceLimits(maxUriUtf8Bytes = TOKEN_URI.length.dec()),
            )
        val name = "soap12-bound"
        assertAuthenticated(verify(name = name, configured = exact), cert)
        pass("ref-uri-at-limit")
        val reason = assertNoParts(verify(name = name, configured = smaller))
        check(
            reason is XmlSignatureFailure.Reference &&
                reason.reason == XmlSignatureReferenceRejection.REFERENCE_LIMIT,
        )
        pass("ref-uri-over-configured-limit")
    }

    private suspend fun verify(
        name: String,
        configured: XmlSoapSignatureVerifier = verifier,
    ): XmlSoapPinnedCertificateVerification =
        configured.verifyWithPinnedCertificate(
            xml = fixtures.getValue("$name.xml").readText(),
            expectedCertificate = cert,
        )
}

private suspend fun assertAuthenticated(
    result: XmlSoapPinnedCertificateVerification,
    cert: X509Certificate,
) {
    val output = result.soap.verification
    check(output is XmlSignatureChecked && output.integrity == XmlSignatureCheckState.VALID)
    val body = checkNotNull(result.soap.body)
    val token = checkNotNull(result.token)
    check(result.soap.timestamp == null && result.soap.headers.isEmpty())
    check(body.root.observedLocation.elementPath == listOf(1) && body.referenceIndex == 0)
    check(token.root.observedLocation.elementPath == listOf(0, 0, 0) && token.referenceIndex == 1)
    val text = token.root.content().filterIsInstance<XmlCanonicalText>().single()
    check(Base64.getMimeDecoder().decode(text.canonicalValue).contentEquals(cert.encoded))
}

private fun assertNoParts(result: XmlSoapPinnedCertificateVerification): XmlSignatureFailure {
    check(result.token == null && result.soap.body == null && result.soap.timestamp == null)
    check(result.soap.headers.isEmpty())
    val verification = result.soap.verification
    check(verification is XmlSignatureRejected)
    return verification.failure
}

private fun certificate(file: File): X509Certificate =
    file.inputStream().use { input ->
        val parsed = CertificateFactory.getInstance("X.509").generateCertificate(input)
        check(parsed is X509Certificate)
        parsed
    }
