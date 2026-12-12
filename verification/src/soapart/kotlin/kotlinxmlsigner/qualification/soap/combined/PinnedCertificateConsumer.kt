package kotlinxmlsigner.qualification.soap.combined

import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSoapPinnedCertificateVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier
import kotlinxmlsigner.XmlSoapTimestampFreshness
import kotlinxmlsigner.XmlSoapTimestampPolicy

private const val WSSE =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
private const val PROJECTED_HEADER_REFERENCE = 3
private val operation =
    XmlExpandedName(
        namespaceUri = "urn:kotlinxmlsigner:synthetic:soap-routing",
        localName = "Operation",
    )

internal object PinnedCertificateConsumer {
    suspend fun run(assets: MatrixAssets, observe: (String) -> Unit) {
        val signer = certificate(assets.bytes("current.der"))
        val different = certificate(assets.bytes("previous.der"))
        val verifier = XmlSoapSignatureVerifier()
        checkTokenVariants(
            assets = assets,
            verifier = verifier,
            signer = signer,
            different = different,
            observe = observe,
        )

        val all = assets.text("soap12-all-parts.xml")
        checkCoveredParts(verifier = verifier, all = all, signer = signer, observe = observe)

        noParts(
            verifier.verifyWithPinnedCertificate(
                xml = all,
                expectedCertificate = signer,
                requiresTimestamp = true,
            ),
        )
        observe("PASS every covered application header must be explicitly selected")

        val bounded =
            XmlSoapSignatureVerifier(
                receiptLimits = XmlSignatureReceiptLimits(maxReceiptEvents = 0),
            )
        noParts(
            bounded.verifyWithPinnedCertificate(
                xml = all,
                expectedCertificate = signer,
                requiredHeaders = listOf(operation),
            ),
        )
        observe("PASS projection failure withholds all protected parts")

        val legacy =
            verifier.verify(xml = all, key = signer.publicKey, requiredHeaders = listOf(operation))
        check(legacy.body == null && legacy.timestamp == null && legacy.headers.isEmpty())
        observe("PASS PublicKey path retains its exact reference profile")
    }
}

private suspend fun assertToken(
    admitted: XmlSoapPinnedCertificateVerification,
    expected: X509Certificate,
) {
    val outcome = admitted.soap.verification
    check(outcome is XmlSignatureChecked && outcome.integrity == XmlSignatureCheckState.VALID)
    val body = checkNotNull(admitted.soap.body)
    check(body.root.observedLocation.elementPath == listOf(1) && body.referenceIndex == 0)
    val token = checkNotNull(admitted.token)
    check(
        token.root.name == XmlExpandedName(namespaceUri = WSSE, localName = "BinarySecurityToken"),
    )
    check(token.root.observedLocation.elementPath == listOf(0, 0, 0) && token.referenceIndex == 1)
    val tokenContent = token.root.content()
    val encoded = tokenContent.filterIsInstance<XmlCanonicalText>().single().canonicalValue
    check(Base64.getMimeDecoder().decode(encoded).contentEquals(expected.encoded))
}

private fun noParts(output: XmlSoapPinnedCertificateVerification) {
    check(
        output.soap.body == null && output.soap.timestamp == null && output.soap.headers.isEmpty(),
    )
    check(output.token == null)
}

private fun certificate(bytes: ByteArray): X509Certificate =
    bytes.inputStream().use { input ->
        val parsed = CertificateFactory.getInstance("X.509").generateCertificate(input)
        check(parsed is X509Certificate)
        parsed
    }

private suspend fun checkTokenVariants(
    assets: MatrixAssets,
    verifier: XmlSoapSignatureVerifier,
    signer: X509Certificate,
    different: X509Certificate,
    observe: (String) -> Unit,
) {
    for (profile in listOf("soap11", "soap12")) {
        val xml = assets.text("$profile-bound.xml")
        val admitted = verifier.verifyWithPinnedCertificate(xml = xml, expectedCertificate = signer)
        assertToken(admitted, signer)
        check(admitted.soap.timestamp == null && admitted.soap.headers.isEmpty())
        observe("PASS $profile exact signed token and Body")
        noParts(
            verifier.verifyWithPinnedCertificate(xml = xml, expectedCertificate = different),
        )
        observe("PASS $profile caller pin is mandatory")
    }
    for (name in listOf("soap12-token-uncovered.xml", "soap11-other-header.xml")) {
        val xml = assets.text(name)
        noParts(verifier.verifyWithPinnedCertificate(xml = xml, expectedCertificate = signer))
    }
    observe("PASS unsigned token and different Security header refused")
}

private suspend fun checkCoveredParts(
    verifier: XmlSoapSignatureVerifier,
    all: String,
    signer: X509Certificate,
    observe: (String) -> Unit,
) {
    val covered =
        verifier.verifyWithPinnedCertificate(
            xml = all,
            expectedCertificate = signer,
            requiredHeaders = listOf(operation),
            requiresTimestamp = true,
        )
    assertToken(covered, signer)
    val timestamp = checkNotNull(covered.soap.timestamp)
    check(
        timestamp.root.observedLocation.elementPath == listOf(0, 0, 1) &&
            timestamp.referenceIndex == 2,
    )
    val header = covered.soap.headers.getValue(operation)
    check(
        header.root.observedLocation.elementPath == listOf(0, 1) &&
            header.referenceIndex == PROJECTED_HEADER_REFERENCE,
    )
    observe("PASS projection includes all four exact protected parts")

    val policy =
        XmlSoapTimestampPolicy(
            maximumAge = 3.minutes,
            clockSkew = Duration.ZERO,
            isExpirationRequired = true,
        )
    val fresh =
        policy.evaluate(
            verification = covered.soap,
            receivedAt = Instant.parse("2026-11-24T13:01:00Z"),
        )
    check(fresh is XmlSoapTimestampFreshness.Fresh && fresh.body === covered.soap.body)
    observe("PASS existing timestamp policy consumes the same SOAP Body")
}
