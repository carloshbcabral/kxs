package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToInt

/** RFC 5280 section 5.3.1 reasons applicable to a complete CRL. */
internal enum class CrlReason(val code: Int) {
    UNSPECIFIED(code = 0),
    KEY_COMPROMISE(code = 1),
    CA_COMPROMISE(code = 2),
    AFFILIATION_CHANGED(code = 3),
    SUPERSEDED(code = 4),
    CESSATION_OF_OPERATION(code = 5),
    CERTIFICATE_HOLD(code = 6),
    PRIVILEGE_WITHDRAWN(code = 9),
    AA_COMPROMISE(code = 10),
}

/** Read every extension before returning a result for a complete, direct, unpartitioned CRL. */
internal object CrlExtensions {
    private const val NUMBER = "2.5.29.20"
    private const val REASON = "2.5.29.21"
    private const val DELTA_INDICATOR = "2.5.29.27"
    private const val ISSUING_DISTRIBUTION_POINT = "2.5.29.28"
    private const val CERTIFICATE_ISSUER = "2.5.29.29"
    private const val FRESHEST_CRL = "2.5.29.46"
    private const val MAX_FIELDS = 3
    private const val MAX_NUMBER_BYTES = 20L
    private const val REASON_DER_BYTES = 3L
    private const val REMOVE_FROM_CRL = 8
    private val unsupported =
        setOf(DELTA_INDICATOR, ISSUING_DISTRIBUTION_POINT, FRESHEST_CRL, CERTIFICATE_ISSUER)

    fun list(
        wrapper: Asn1Element,
        inspect: (Asn1Element) -> Unit = {},
        checkpoint: () -> Unit,
    ): String? {
        requireCertificate(wrapper.tag == contextTag(0uL))
        val sequence = certificateDer {
            wrapper.asStructure().children.singleOrNull() ?: rejectCertificate()
        }
        val value =
            read(sequence = sequence, target = NUMBER, inspect = inspect, checkpoint = checkpoint)
                ?: return null
        return certificateDer {
            requireCertificate(value.tag == Asn1Element.Tag.INT)
            requireCertificate(value.contentLengthLong in 1L..MAX_NUMBER_BYTES)
            val number = value.asPrimitive().decodeToAsn1Integer()
            requireCertificate(number.sign == Asn1Integer.Sign.POSITIVE)
            requireCertificate(number.encodeToTlv().derEncoded.contentEquals(value.derEncoded))
            if (number.isZero()) "00" else number.magnitude.toHexString()
        }
    }

    fun entry(
        sequence: Asn1Element,
        inspect: (Asn1Element) -> Unit = {},
        checkpoint: () -> Unit,
    ): CrlReason? {
        val value =
            read(sequence = sequence, target = REASON, inspect = inspect, checkpoint = checkpoint)
                ?: return null
        val tag = Asn1Element.Tag.ENUM
        requireCertificate(value.tag == tag && value.contentLengthLong == 1L)
        val code = certificateDer { value.asPrimitive().decodeToInt(tag) }
        requireSupported(code != REMOVE_FROM_CRL)
        return CrlReason.entries.firstOrNull { it.code == code } ?: rejectCertificate()
    }

    private fun read(
        sequence: Asn1Element,
        target: String,
        inspect: (Asn1Element) -> Unit,
        checkpoint: () -> Unit,
    ): Asn1Element? {
        val extensions = certificateDer { sequence.asSequence().children }
        requireCertificate(extensions.isNotEmpty())
        val seen = mutableSetOf<String>()
        var result: Asn1Element? = null
        for (extension in extensions) {
            checkpoint()
            val fields = certificateDer { extension.asSequence().children }
            requireCertificate(fields.size in 2..MAX_FIELDS)
            val oid = certificateDer { certificateOid(fields.first()) }
            requireCertificate(seen.add(oid))
            val octets = fields.last()
            requireCertificate(octets.tag == Asn1Element.Tag.OCTET_STRING)
            if (fields.size == MAX_FIELDS) rejectCritical(fields[1])
            requireSupported(oid !in unsupported)
            checkValue(oid, target, octets)
            val value = CertificateExtensions.innerValue(octets, checkpoint)
            inspect(value)
            if (oid == target) result = value
        }
        return result
    }

    private fun checkValue(oid: String, target: String, octets: Asn1Element) {
        // With a 20-octet INTEGER the tag and DER length each occupy one octet.
        when (oid) {
            NUMBER ->
                requireCertificate(
                    target == NUMBER && octets.contentLengthLong <= MAX_NUMBER_BYTES + 2,
                )
            REASON ->
                requireCertificate(target == REASON && octets.contentLengthLong == REASON_DER_BYTES)
        }
    }

    private fun rejectCritical(field: Asn1Element): Nothing {
        // DER omits DEFAULT FALSE. Only canonical TRUE can denote an unsupported critical
        // extension.
        requireCertificate(field.tag == Asn1Element.Tag.BOOL && field.contentLengthLong == 1L)
        requireCertificate(
            certificateDer { Asn1.Bool(true).derEncoded.contentEquals(field.derEncoded) },
        )
        rejectPath(CertificatePathStatus.UNSUPPORTED_CONFIGURATION)
    }
}
