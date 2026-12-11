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
    val bindingExpectations =
        listOf(
            "FIRST_MATCHES" to null,
            "FIRST_DIFFERS" to XmlSignatureRejection.SIGNING_CERTIFICATE_MISMATCH,
            "OPTIONAL_HINT" to null,
            "MALFORMED_HINT" to XmlSignatureRejection.MALFORMED_VALUE,
            "NONE" to XmlSignatureRejection.STRUCTURE,
            "DUPLICATE" to XmlSignatureRejection.STRUCTURE,
            "EMPTY" to XmlSignatureRejection.STRUCTURE,
            "NINE_REFERENCES" to XmlSignatureRejection.VALUE_LIMIT,
        )
    require(arguments.size == bindingExpectations.size + FIRST_XML_POSITION)
    val cert = Files.readAllBytes(Paths.get(arguments[0]))
    val sourceKey = Files.readAllBytes(Paths.get(arguments[1]))
    val signer = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(sourceKey))
    val verifier = XmlSignatureVerifier()
    val ids =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )
    val payload =
        XmlPayloadRequirement(
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName =
                        XmlExpandedName(namespaceUri = FIXTURE_NAMESPACE, localName = "Payload"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = FIXTURE_NAMESPACE, localName = "Envelope"),
                ),
        )
    for ((index, expectation) in bindingExpectations.withIndex()) {
        val (id, expectedRejection) = expectation
        val xml =
            Files.readAllBytes(Paths.get(arguments[index + FIRST_XML_POSITION])).decodeToString()
        checkAdmitted(
            verifier.verify(xml = xml, key = signer, requiredPayload = payload, idPolicy = ids),
        )
        val result =
            verifier.verifyWithSigningCertificate(
                xml = xml,
                signingCertificateDer = cert,
                requiredPayload = payload,
                idPolicy = ids,
            )
        if (expectedRejection == null) {
            checkAdmitted(result)
        } else {
            val rejected = (result as XmlSignatureRejected).failure as XmlSignatureFailure.Signature
            check(rejected.reason == expectedRejection) {
                "$id: expected $expectedRejection, got ${rejected.reason}"
            }
        }
        System.out.println(id)
    }
}

private fun checkAdmitted(result: XmlSignatureVerification) {
    check(result is XmlSignatureChecked)
    check(result.integrity == XmlSignatureCheckState.VALID)
    checkNotNull(result.payload)
}

private const val FIXTURE_NAMESPACE = "urn:kotlinxmlsigner:synthetic:xades"
private const val FIRST_XML_POSITION = 2
