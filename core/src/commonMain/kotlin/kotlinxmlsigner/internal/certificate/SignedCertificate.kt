package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.checkDerBounds

/**
 * Signature envelope only. Name, purpose, validity and extension policy belong to path assessment.
 */
internal class SignedCertificate
private constructor(
    private val identifier: Asn1Element,
    val fields: List<Asn1Element>,
    private val tbs: Asn1Element,
    private val signature: Asn1Element,
) {
    val algorithm: CertificateAlgorithm
        get() = certificateDer { CertificateAlgorithm.read(inner = fields[1], outer = identifier) }

    fun signedBytes(): ByteArray = tbs.derEncoded

    fun signatureBytes(): ByteArray = certificateDer {
        val bits = signature.asPrimitive().asAsn1BitString()
        requireCertificate(bits.numPaddingBits == 0.toByte())
        bits.bitCarryingBytes
    }

    companion object {
        const val MAX_BYTES = 16_384
        private const val WIRE_DEPTH = 32
        private const val WIRE_NODES = 4_096
        private const val CERTIFICATE_FIELDS = 3

        fun read(
            snapshot: ByteArray,
            checkpoint: () -> Unit,
            inspect: (Asn1Element) -> Unit = {},
            onInvalidDer: () -> Nothing = { rejectCertificate() },
            onLimit: () -> Nothing = { rejectCertificate() },
        ): SignedCertificate {
            if (snapshot.size !in 1..MAX_BYTES) onInvalidDer()
            checkpoint()
            val root =
                try {
                    certificateDer { Asn1Element.parse(snapshot, limit = snapshot.size.toLong()) }
                } catch (failure: CertificateSignatureException) {
                    if (failure.reason != CertificateSignatureRejection.INVALID_CERTIFICATE) {
                        throw failure
                    }
                    onInvalidDer()
                }
            root.checkDerBounds(
                maxNodes = WIRE_NODES,
                maxDepth = WIRE_DEPTH,
                checkpoint = checkpoint,
            ) {
                onLimit()
            }
            inspect(root)
            if (!certificateDer { root.derEncoded.contentEquals(snapshot) }) onInvalidDer()
            val envelope = certificateDer { root.asSequence().children }
            requireCertificate(envelope.size == CERTIFICATE_FIELDS)
            val tbs = envelope.first()
            val fields =
                TbsLayout.fields(certificateDer { tbs.asSequence().children }, onInvalidDer)
            return certificateDer {
                val outer = envelope[1]
                requireCertificate(fields[1].derEncoded.contentEquals(outer.derEncoded))
                val identifier = outer.asSequence().children
                requireCertificate(identifier.size in 1..2)
                requireCertificate(certificateOid(identifier.first()).isNotEmpty())
                SignedCertificate(
                    identifier = outer,
                    fields = fields,
                    tbs = tbs,
                    signature = envelope.last(),
                )
            }
        }
    }
}

private object TbsLayout {
    private const val REQUIRED = 6
    private const val MAX_SERIAL_BYTES = 20
    private const val EXTENSIONS = 3uL
    private const val VERSION_3 = 2
    private val versionTag =
        Asn1Element.Tag(0uL, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

    fun fields(tbs: List<Asn1Element>, onInvalidDer: () -> Nothing): List<Asn1Element> {
        val hasVersion = tbs.firstOrNull()?.tag == versionTag
        val version = if (hasVersion) certificateDer { version(tbs.first()) } else 0
        if (hasVersion && version == 0) onInvalidDer()
        val fields = if (hasVersion) tbs.drop(1) else tbs
        certificateDer { checkFields(fields, version) }
        return fields
    }

    private fun checkFields(fields: List<Asn1Element>, version: Int) {
        requireCertificate(fields.size >= REQUIRED)
        val serial = fields.first()
        requireCertificate(serial.contentLengthLong in 1L..MAX_SERIAL_BYTES.toLong())
        val number = serial.asPrimitive().decodeToAsn1Integer()
        requireCertificate(number.sign == Asn1Integer.Sign.POSITIVE && !number.isZero())
        for (index in 1 until REQUIRED) {
            requireCertificate(fields[index].tag == Asn1Element.Tag.SEQUENCE)
        }
        optionalFields(fields.drop(REQUIRED), version)
    }

    private fun version(wrapper: Asn1Element): Int {
        val value = wrapper.asStructure().children.singleOrNull() ?: rejectCertificate()
        return value.asPrimitive().decodeToInt().also { requireCertificate(it in 0..VERSION_3) }
    }

    private fun optionalFields(fields: List<Asn1Element>, version: Int) {
        var previous = 0uL
        for (field in fields) {
            val number = field.tag.tagValue
            val isExtension = number == EXTENSIONS
            requireCertificate(version > 0 && number in 1uL..EXTENSIONS && number > previous)
            val tag =
                Asn1Element.Tag(
                    number,
                    constructed = isExtension,
                    tagClass = TagClass.CONTEXT_SPECIFIC,
                )
            requireCertificate(field.tag == tag)
            if (isExtension) {
                requireCertificate(version == VERSION_3)
                val sequence = field.asStructure().children.singleOrNull() ?: rejectCertificate()
                requireCertificate(sequence.asSequence().children.isNotEmpty())
            } else {
                val id = field.asPrimitive().asAsn1BitString(tag)
                requireCertificate(id.bitCarryingBytes.isNotEmpty())
            }
            previous = number
        }
    }
}
