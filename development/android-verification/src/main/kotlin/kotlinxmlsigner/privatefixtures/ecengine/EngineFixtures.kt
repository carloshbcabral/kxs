package kotlinxmlsigner.privatefixtures.ecengine

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerification

internal const val SOURCE: String =
    "<?before retained?><r xmlns=\"urn:engine\"><v>signed value</v><!--retained--></r>"
internal const val DS: String = "http://www.w3.org/2000/09/xmldsig#"

internal fun ecKey(bits: Int): KeyPair =
    KeyPairGenerator.getInstance("EC")
        .apply {
            initialize(ECGenParameterSpec("secp${bits}r1"))
        }
        .generateKeyPair()

internal fun rsaKey(): KeyPair =
    KeyPairGenerator.getInstance("RSA").apply { initialize(RSA_BITS) }.generateKeyPair()

internal fun requirement(): XmlPayloadRequirement =
    XmlPayloadRequirement(
        XmlElementLocation(
            emptyList(),
            XmlExpandedName(namespaceUri = "urn:engine", localName = "r"),
            null,
        ),
    )

internal fun requireValid(result: XmlSignatureVerification): XmlSignatureChecked {
    check(result is XmlSignatureChecked)
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.references.size == 1)
    check(result.references.single().state == XmlSignatureCheckState.VALID)
    checkNotNull(result.payload)
    check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.certificatePath == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.revocation == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
    return result
}

internal fun requireRejected(
    result: XmlSignatureVerification,
    reason: XmlSignatureRejection,
): Unit {
    check(result is XmlSignatureRejected)
    val failure = result.failure
    check(failure is XmlSignatureFailure.Signature && failure.reason == reason)
}

internal fun rawSignature(xml: String): ByteArray = Base64.getDecoder().decode(signatureText(xml))

private fun signatureText(xml: String): String {
    val match =
        checkNotNull(
            Regex("<(?:[A-Za-z0-9]+:)?SignatureValue>([^<]*)</(?:[A-Za-z0-9]+:)?SignatureValue>")
                .find(xml),
        )
    return match.groupValues[1]
}

internal fun withSignature(xml: String, bytes: ByteArray): String =
    xml.replace(oldValue = signatureText(xml), newValue = Base64.getEncoder().encodeToString(bytes))

internal fun checkedXml(result: Any): String {
    check(result is XmlCreatedSignature)
    return result.xml
}

internal fun nativeSignature(key: KeyPair, hash: Int, message: ByteArray): ByteArray =
    Signature.getInstance("SHA${hash}withECDSA").run {
        initSign(key.private)
        update(message)
        sign()
    }

internal fun nativeVerify(key: PublicKey, hash: Int, message: ByteArray, der: ByteArray): Boolean =
    Signature.getInstance("SHA${hash}withECDSA").run {
        initVerify(key)
        update(message)
        verify(der)
    }

private const val RSA_BITS: Int = 2048
internal const val INTEROP_CASES: Int = 18
internal const val EC_RAW_BYTES: Int = 64
internal const val EC_SCALAR_BYTES: Int = 32
internal const val EC_DER_HIGH_COMPONENT_BYTES: Int = 72
internal const val HOST_PASS_CASES: Int = 166
