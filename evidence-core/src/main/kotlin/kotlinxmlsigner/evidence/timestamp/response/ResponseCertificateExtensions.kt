package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element

internal const val EKU_EXTENSION: String = "2.5.29.37"
internal const val KEY_USAGE_EXTENSION: String = "2.5.29.15"
internal const val BASIC_CONSTRAINTS_EXTENSION: String = "2.5.29.19"

internal data class NativeCertificateExtensions(
    val critical: Set<String>,
    val oids: Set<String>,
    val purpose: NativeCertificatePurpose,
)

internal data class NativeCertificatePurpose(
    val extendedKeyUsage: List<String>?,
    val keyUsage: BooleanArray?,
    val isCertificateAuthority: Boolean,
)

internal object ResponseCertificateExtensions {
    private const val EXTENSION_FIELDS: Int = 3

    fun read(tbs: List<Asn1Element>, operation: ResponseOperation): NativeCertificateExtensions {
        val extensions = tbs.filter { it.tag == ResponseDer.context(3uL, isConstructed = true) }
        if (extensions.size > 1) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val values = mutableMapOf<String, Asn1Element>()
        val critical = mutableSetOf<String>()
        if (extensions.isNotEmpty()) {
            val outer = extensions.first().asStructure()
            val fields = ResponseDer.sequence(ResponseDer.single(outer.children))
            if (fields.isEmpty()) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            for (field in fields) {
                operation.checkpoint()
                readExtension(field, values, critical)
            }
        }
        val purpose =
            NativeCertificatePurpose(
                values[EKU_EXTENSION]?.let { CertificatePurposeSchema.eku(it, operation) },
                values[KEY_USAGE_EXTENSION]?.let { CertificatePurposeSchema.usage(it, operation) },
                values[BASIC_CONSTRAINTS_EXTENSION]?.let {
                    CertificatePurposeSchema.constraints(it, operation)
                } == true,
            )
        return NativeCertificateExtensions(
            critical = critical.toSet(),
            oids = values.keys.toSet(),
            purpose = purpose,
        )
    }

    private fun readExtension(
        element: Asn1Element,
        values: MutableMap<String, Asn1Element>,
        critical: MutableSet<String>,
    ) {
        val fields = ResponseDer.sequence(element)
        if (fields.size !in 2..EXTENSION_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val oid = ResponseDer.oid(fields.first())
        if (oid in values) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        if (fields.size == EXTENSION_FIELDS) {
            if (!ResponseDer.boolean(fields[1])) {
                rejectResponse(TimestampResponseRejection.INVALID_DER)
            }
            critical.add(oid)
        }
        if (fields.last().tag != Asn1Element.Tag.OCTET_STRING) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        values[oid] = fields.last()
    }
}
