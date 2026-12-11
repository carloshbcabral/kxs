package kotlinxmlsigner.privatecoverage.signaturegap

import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

private const val BOUNDARY_RSA_BITS = 8_192
private const val BOUNDARY_SIGNATURE_BYTES = 1_024
private const val SIGNATURE_VALUE_OPEN = "<ds:SignatureValue>"
private const val SIGNATURE_VALUE_CLOSE = "</ds:SignatureValue>"

/**
 * Adapted from the root's predeclared RB8192 four-case caller; only reporting/asset access differ.
 */
internal suspend fun GapSuite.rsa8192Cases(
    inputs: GapInputs,
    workerDispatcher: CoroutineDispatcher,
) {
    val sourceXml = inputs.bytes("rsa8192/source.xml").toString(Charsets.UTF_8)
    val key =
        KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(inputs.bytes("rsa8192/RSA8192.public.x509")))
    check(key is RSAPublicKey && key.modulus.bitLength() == BOUNDARY_RSA_BITS)
    val requirement =
        XmlPayloadRequirement(
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName =
                        XmlExpandedName(namespaceUri = "urn:payload", localName = "Payload"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = "urn:env", localName = "Envelope"),
                ),
        )
    val policy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )
    suspend fun verify(
        verifier: XmlSignatureVerifier,
        xml: String = sourceXml,
    ): XmlSignatureVerification =
        verifier.verify(xml = xml, key = key, requiredPayload = requirement, idPolicy = policy)
    case(id = "SG049", subject = GapSubject.PUBLIC_FACADE) {
        boundary8192Valid(verify(XmlSignatureVerifier(workerDispatcher = workerDispatcher)))
    }
    case(id = "SG050", subject = GapSubject.PUBLIC_FACADE) {
        boundary8192Rejected(
            result =
                verify(
                    XmlSignatureVerifier(
                        rsaPolicy = XmlSignatureRsaPolicy(maximumBits = BOUNDARY_RSA_BITS - 1),
                        workerDispatcher = workerDispatcher,
                    ),
                ),
            reason = XmlSignatureRejection.KEY_SIZE,
        )
    }
    case(id = "SG051", subject = GapSubject.PUBLIC_FACADE) {
        boundary8192Rejected(
            result =
                verify(
                    XmlSignatureVerifier(
                        signatureLimits =
                            XmlSignatureLimits(maxSignatureBytes = BOUNDARY_SIGNATURE_BYTES - 1),
                        workerDispatcher = workerDispatcher,
                    ),
                ),
            reason = XmlSignatureRejection.VALUE_LIMIT,
        )
    }
    case(id = "SG052", subject = GapSubject.PUBLIC_FACADE) {
        boundary8192Rejected(
            result =
                verify(
                    verifier = XmlSignatureVerifier(workerDispatcher = workerDispatcher),
                    xml = boundary8192ShortSignature(sourceXml),
                ),
            reason = XmlSignatureRejection.SIGNATURE_WIDTH,
        )
    }
}

private fun boundary8192Valid(result: XmlSignatureVerification) {
    check(result is XmlSignatureChecked)
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.references.isNotEmpty())
    check(result.references.all { it.state == XmlSignatureCheckState.VALID && it.failure == null })
    check(result.coverage.state == XmlPayloadCoverageState.MATCH && result.coverage.failure == null)
    check(result.payload != null && result.coverage.witness != null)
    check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.certificatePath == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.revocation == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
}

private fun boundary8192Rejected(result: XmlSignatureVerification, reason: XmlSignatureRejection) {
    check(result is XmlSignatureRejected)
    val failure = result.failure
    check(failure is XmlSignatureFailure.Signature && failure.reason == reason)
}

private fun boundary8192ShortSignature(source: String): String {
    val opening = source.indexOf(string = SIGNATURE_VALUE_OPEN)
    check(opening >= 0)
    check(source.indexOf(string = SIGNATURE_VALUE_OPEN, startIndex = opening + 1) < 0)
    val start = opening + SIGNATURE_VALUE_OPEN.length
    val end = source.indexOf(string = SIGNATURE_VALUE_CLOSE, startIndex = start)
    check(end >= start)
    check(source.indexOf(string = SIGNATURE_VALUE_CLOSE, startIndex = end + 1) < 0)
    val lexical =
        source
            .substring(startIndex = start, endIndex = end)
            .replace(oldValue = "&#13;", newValue = "\r")
    val compact = lexical.filter { it !in " \t\r\n" }
    val original = Base64.getDecoder().decode(compact)
    check(original.size == BOUNDARY_SIGNATURE_BYTES)
    val shortened =
        Base64.getEncoder().encodeToString(original.copyOf(newSize = BOUNDARY_SIGNATURE_BYTES - 1))
    return source.replaceRange(startIndex = start, endIndex = end, replacement = shortened)
}
