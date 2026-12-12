package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.internal.certificate.CertificateName

private const val DIRECTORY_NAME = 4uL

internal fun CmsCertificate.matchesSid(sid: Asn1Element, operation: ResponseOperation): Boolean {
    if (sid.tag != Asn1Element.Tag.SEQUENCE) {
        return ski?.let { identifier ->
            // Retain the paired debit for accessing the extension wrapper during SKI matching.
            operation.budget?.visitNode()
            identifier.contentEquals(sid.asPrimitive().content)
        } == true
    }
    val fields = ResponseDer.sequence(sid)
    if (fields.size != 2) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
    return matchesIssuer(name = fields.first(), number = fields.last())
}

internal fun CmsCertificate.matchesEss(binding: EssBinding): Boolean {
    val issuerSerial = binding.issuerSerial ?: return true
    val fields = ResponseDer.sequence(issuerSerial)
    if (fields.size != 2) rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
    val names = ResponseDer.sequence(fields.first())
    val directory = names.singleOrNull()
    return if (directory?.tag == ResponseDer.context(DIRECTORY_NAME, isConstructed = true)) {
        val name = ResponseDer.single(directory.asStructure().children)
        matchesIssuer(name = name, number = fields.last())
    } else {
        false
    }
}

private fun CmsCertificate.matchesIssuer(name: Asn1Element, number: Asn1Element): Boolean =
    CertificateName.read(name) == issuer &&
        ResponseDer.integer(number) == ResponseDer.integer(serial)
