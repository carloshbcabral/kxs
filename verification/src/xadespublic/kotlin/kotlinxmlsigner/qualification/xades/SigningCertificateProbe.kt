package kotlinxmlsigner.qualification.xades

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

internal fun main(arguments: Array<String>): Unit = runBlocking {
    require(arguments.size == DigestFixture.entries.size)
    fun bytes(fixture: DigestFixture): ByteArray =
        Files.readAllBytes(Paths.get(arguments[fixture.ordinal]))
    val xml = bytes(DigestFixture.BASE_XML).decodeToString()
    val cert = bytes(DigestFixture.BASE_CERTIFICATE)
    val alternate = bytes(DigestFixture.BASE_ALTERNATE_CERTIFICATE)
    val verifier = XmlSignatureVerifier()
    val idPolicy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )
    val payload =
        XmlPayloadRequirement(
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName =
                        XmlExpandedName(namespaceUri = FIXTURE_NS, localName = "Payload"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = FIXTURE_NS, localName = "Envelope"),
                ),
        )

    suspend fun verify(signature: String, der: ByteArray): XmlSignatureVerification =
        verifier.verifyWithSigningCertificate(
            xml = signature,
            signingCertificateDer = der,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )

    checkAdmitted(verify(xml, cert))
    checkAdmitted(
        verify(
            signature = bytes(DigestFixture.OTHER_XML).decodeToString(),
            der = bytes(DigestFixture.OTHER_SIGNER_CERTIFICATE),
        ),
    )
    System.out.println("EXACT_CERTIFICATE_DIGEST_ADMITS_SIGNED_PAYLOAD")

    val signer =
        KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(bytes(DigestFixture.BASE_PUBLIC_KEY)))
    checkAdmitted(
        verifier.verify(xml = xml, key = signer, requiredPayload = payload, idPolicy = idPolicy),
    )
    requireRejection(verify(xml, alternate), XmlSignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
    System.out.println("VALID_SIGNATURE_WITH_SAME_KEY_CANNOT_SUBSTITUTE_CERTIFICATE")

    val wrongKey = verify(xml, bytes(DigestFixture.OTHER_TSA_CERTIFICATE)) as XmlSignatureChecked
    check(wrongKey.signature == XmlSignatureCheckState.INVALID && wrongKey.payload == null)
    System.out.println("SUPPLIED_CERTIFICATE_PUBLIC_KEY_VERIFIES_SIGNATURE")

    requireRejection(verify(xml, cert + byteArrayOf(0)), XmlSignatureRejection.MALFORMED_VALUE)
    requireRejection(verify(xml, byteArrayOf()), XmlSignatureRejection.MALFORMED_VALUE)
    System.out.println("DER_CERTIFICATE_REQUIRES_COMPLETE_EXACT_ENCODING")

    requireRejection(
        verify(xml, ByteArray(OVERSIZED_CERTIFICATE_BYTES)),
        XmlSignatureRejection.VALUE_LIMIT,
    )
    System.out.println("CERTIFICATE_INPUT_LIMIT_PRECEDES_DECODING")

    checkChangedPayload(xml = xml, cert = cert, verify = ::verify)
    System.out.println("SIGNED_CERTIFICATE_CANNOT_RESTORE_UNVERIFIED_PAYLOAD")

    verifyExtendedDigests(bytes = ::bytes, verify = ::verify)
}

private suspend fun checkChangedPayload(
    xml: String,
    cert: ByteArray,
    verify: suspend (String, ByteArray) -> XmlSignatureVerification,
) {
    val changed =
        xml.replace(
            oldValue = "Synthetic signing data, café.",
            newValue = "Changed synthetic payload.",
        )
    check(changed != xml)
    val rejectedPayload = verify(changed, cert) as XmlSignatureChecked
    check(
        rejectedPayload.integrity == XmlSignatureCheckState.INVALID &&
            rejectedPayload.payload == null,
    )
}

private suspend fun verifyExtendedDigests(
    bytes: (DigestFixture) -> ByteArray,
    verify: suspend (String, ByteArray) -> XmlSignatureVerification,
) {
    val extendedCertificate = bytes(DigestFixture.EXTENDED_CERTIFICATE)
    val extendedAlternate = bytes(DigestFixture.EXTENDED_ALTERNATE_CERTIFICATE)
    val expectedDigests =
        listOf(
            Triple(
                first = "SHA384",
                second = DigestFixture.SHA384_EXACT_XML,
                third = DigestFixture.SHA384_SHORT_XML,
            ),
            Triple(
                first = "SHA512",
                second = DigestFixture.SHA512_EXACT_XML,
                third = DigestFixture.SHA512_SHORT_XML,
            ),
        )
    for ((label, exact, short) in expectedDigests) {
        val exactXml = bytes(exact).decodeToString()
        checkAdmitted(verify(exactXml, extendedCertificate))
        System.out.println("${label}_EXACT_CERTIFICATE_DIGEST_ADMITS_PAYLOAD")
        requireRejection(
            verify(exactXml, extendedAlternate),
            XmlSignatureRejection.SIGNING_CERTIFICATE_MISMATCH,
        )
        System.out.println("${label}_SAME_KEY_CERTIFICATE_MISMATCH")
        requireRejection(
            verify(bytes(short).decodeToString(), extendedCertificate),
            XmlSignatureRejection.DIGEST_ENCODING,
        )
        System.out.println("${label}_SHORT_SIGNED_DIGEST_IS_REJECTED")
    }
}

private fun checkAdmitted(result: XmlSignatureVerification) {
    val verification = result as XmlSignatureChecked
    check(verification.integrity == XmlSignatureCheckState.VALID)
    checkNotNull(verification.payload)
}

private fun requireRejection(result: XmlSignatureVerification, reason: XmlSignatureRejection) {
    val rejected = (result as XmlSignatureRejected).failure as XmlSignatureFailure.Signature
    check(rejected.reason == reason)
}

private enum class DigestFixture {
    BASE_XML,
    BASE_CERTIFICATE,
    BASE_PUBLIC_KEY,
    BASE_ALTERNATE_CERTIFICATE,
    OTHER_XML,
    OTHER_SIGNER_CERTIFICATE,
    OTHER_TSA_CERTIFICATE,
    EXTENDED_CERTIFICATE,
    EXTENDED_ALTERNATE_CERTIFICATE,
    SHA384_EXACT_XML,
    SHA384_SHORT_XML,
    SHA512_EXACT_XML,
    SHA512_SHORT_XML,
}

private const val FIXTURE_NS = "urn:kotlinxmlsigner:synthetic:xades"
private const val OVERSIZED_CERTIFICATE_BYTES = 16_385
