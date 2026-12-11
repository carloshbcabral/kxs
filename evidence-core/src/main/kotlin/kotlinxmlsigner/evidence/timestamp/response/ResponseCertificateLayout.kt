package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.decodeToInt

/** Internal schema faults map to existing public rejection categories at the signer boundary. */
internal enum class CertificateLayoutFault {
    MISSING_REQUIRED_FIELDS,
    VERSION_WRAPPER,
    VERSION_VALUE,
    EXPLICIT_DEFAULT,
    REQUIRED_FIELD_TAG,
    OPTIONAL_LAYOUT,
    OPTIONAL_VERSION,
    EMPTY_EXTENSIONS,
}

internal class CertificateLayoutException(val fault: CertificateLayoutFault) :
    IllegalArgumentException("Invalid certificate layout.")

/** Native-model field selection only; this does not validate signatures, trust or field values. */
internal object ResponseCertificateLayout {
    private const val REQUIRED_FIELDS: Int = 6
    private const val PUBLIC_KEY_INDEX: Int = 5
    private const val V1: Int = 0
    private const val V2: Int = 1
    private const val V3: Int = 2
    private const val EXTENSIONS: ULong = 3uL

    fun subjectPublicKeyInfo(
        tbs: List<Asn1Element>,
        checkpoint: () -> Unit,
    ): Asn1Element {
        checkpoint()
        val first = tbs.firstOrNull() ?: fail(CertificateLayoutFault.MISSING_REQUIRED_FIELDS)
        val hasVersion =
            first.tag.tagClass == TagClass.CONTEXT_SPECIFIC && first.tag.tagValue == 0uL
        val version = if (hasVersion) version(first) else V1
        val fields = if (hasVersion) tbs.drop(1) else tbs
        required(fields, checkpoint)
        optional(fields.drop(REQUIRED_FIELDS), version, checkpoint)
        checkpoint()
        return fields[PUBLIC_KEY_INDEX]
    }

    private fun version(element: Asn1Element): Int {
        if (element.tag != ResponseDer.context(0uL, isConstructed = true)) {
            fail(CertificateLayoutFault.VERSION_WRAPPER)
        }
        val children = element.asStructure().children
        if (children.size != 1 || children.first().tag != Asn1Element.Tag.INT) {
            fail(CertificateLayoutFault.VERSION_WRAPPER)
        }
        val value =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                children.first().asPrimitive().decodeToInt()
            }
        if (value !in V1..V3) {
            fail(CertificateLayoutFault.VERSION_VALUE)
        }
        if (value == V1) {
            fail(CertificateLayoutFault.EXPLICIT_DEFAULT)
        }
        return value
    }

    private fun required(fields: List<Asn1Element>, checkpoint: () -> Unit) {
        if (fields.size < REQUIRED_FIELDS) {
            fail(CertificateLayoutFault.MISSING_REQUIRED_FIELDS)
        }
        for (index in 0 until REQUIRED_FIELDS) {
            checkpoint()
            val tag = if (index == 0) Asn1Element.Tag.INT else Asn1Element.Tag.SEQUENCE
            if (fields[index].tag != tag) {
                fail(CertificateLayoutFault.REQUIRED_FIELD_TAG)
            }
        }
    }

    private fun optional(fields: List<Asn1Element>, version: Int, checkpoint: () -> Unit) {
        var previous = 0uL
        for (field in fields) {
            checkpoint()
            val number = field.tag.tagValue
            if (
                field.tag.tagClass != TagClass.CONTEXT_SPECIFIC ||
                    number !in 1uL..EXTENSIONS ||
                    number <= previous
            ) {
                fail(CertificateLayoutFault.OPTIONAL_LAYOUT)
            }
            previous = number
            if (version < V2 || (number == EXTENSIONS && version != V3)) {
                fail(CertificateLayoutFault.OPTIONAL_VERSION)
            }
            if (field.tag != ResponseDer.context(number, isConstructed = number == EXTENSIONS)) {
                fail(CertificateLayoutFault.OPTIONAL_LAYOUT)
            }
            if (number == EXTENSIONS) {
                extensions(field)
            }
        }
    }

    private fun extensions(field: Asn1Element) {
        val children = field.asStructure().children
        if (children.size != 1 || children.first().tag != Asn1Element.Tag.SEQUENCE) {
            fail(CertificateLayoutFault.OPTIONAL_LAYOUT)
        }
        if (children.first().asSequence().children.isEmpty()) {
            fail(CertificateLayoutFault.EMPTY_EXTENSIONS)
        }
    }

    private fun fail(fault: CertificateLayoutFault): Nothing =
        throw CertificateLayoutException(fault)
}
