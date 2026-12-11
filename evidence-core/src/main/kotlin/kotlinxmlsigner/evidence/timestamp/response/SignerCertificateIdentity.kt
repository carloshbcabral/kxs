package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import javax.security.auth.x500.X500Principal

internal object SignerCertificateIdentity {
    private const val SKI_OID: String = "2.5.29.14"
    private const val DIRECTORY_NAME: ULong = 4uL

    fun matchesSid(
        sid: Asn1Element,
        candidate: CertificateCandidate,
        operation: ResponseOperation,
    ): Boolean =
        if (sid.tag == Asn1Element.Tag.SEQUENCE) {
            issuerAndSerial(ResponseDer.sequence(sid), candidate)
        } else {
            val extension = candidate.certificate.getExtensionValue(SKI_OID)
            if (extension == null) {
                false
            } else {
                val outer =
                    ResponseDer.parse(
                        bytes = extension,
                        limits = operation.limits,
                        checkpoint = operation.checkpoint,
                        budget = operation.budget,
                    )
                val bytes =
                    ResponseDer.octets(
                        outer,
                        CERTIFICATE_BYTES,
                        TimestampResponseRejection.CERTIFICATE_LIMIT,
                    )
                val inner =
                    ResponseDer.parse(
                        bytes = bytes,
                        limits = operation.limits,
                        checkpoint = operation.checkpoint,
                        budget = operation.budget,
                    )
                val ski =
                    ResponseDer.octets(
                        inner,
                        CERTIFICATE_BYTES,
                        TimestampResponseRejection.CERTIFICATE_LIMIT,
                    )
                val expected =
                    responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                        sid.asPrimitive().content
                    }
                ski.contentEquals(expected)
            }
        }

    fun matchesEss(ess: EssBinding, candidate: CertificateCandidate): Boolean {
        val issuerSerial = ess.issuerSerial ?: return true
        return matchesIssuerSerial(issuerSerial, candidate)
    }

    private fun matchesIssuerSerial(
        issuerSerial: Asn1Element,
        candidate: CertificateCandidate,
    ): Boolean {
        val fields = ResponseDer.sequence(issuerSerial)
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        val names = ResponseDer.sequence(fields.first())
        if (
            names.size != 1 ||
                names.first().tag != ResponseDer.context(DIRECTORY_NAME, isConstructed = true)
        ) {
            return false
        }
        val name = ResponseDer.single(names.first().asStructure().children)
        return name(name) == candidate.certificate.issuerX500Principal &&
            serial(fields.last(), candidate)
    }

    fun name(element: Asn1Element): X500Principal =
        responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
            X500Principal(
                ResponseDer.encoded(
                    element,
                    CERTIFICATE_BYTES,
                    TimestampResponseRejection.CERTIFICATE_LIMIT,
                ),
            )
        }

    private fun issuerAndSerial(
        fields: List<Asn1Element>,
        candidate: CertificateCandidate,
    ): Boolean {
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return name(fields.first()) == candidate.certificate.issuerX500Principal &&
            serial(fields.last(), candidate)
    }

    private fun serial(element: Asn1Element, candidate: CertificateCandidate): Boolean {
        val supplied = ResponseDer.integer(element)
        val expected =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                Asn1Integer.fromTwosComplement(candidate.certificate.serialNumber.toByteArray())
            }
        return supplied == expected
    }
}
