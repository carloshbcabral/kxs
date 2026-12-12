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
    val algorithm: CertificateAlgorithm,
    private val tbs: Asn1Element,
    private val signature: Asn1Element,
) {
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

        fun read(snapshot: ByteArray, checkpoint: () -> Unit): SignedCertificate {
            requireCertificate(snapshot.size in 1..MAX_BYTES)
            checkpoint()
            val root = certificateDer {
                Asn1Element.parse(snapshot, limit = snapshot.size.toLong())
            }
            root.checkDerBounds(
                maxNodes = WIRE_NODES,
                maxDepth = WIRE_DEPTH,
                checkpoint = checkpoint,
            ) {
                rejectCertificate()
            }
            return certificateDer {
                requireCertificate(root.derEncoded.contentEquals(snapshot))
                val envelope = root.asSequence().children
                requireCertificate(envelope.size == CERTIFICATE_FIELDS)
                val tbs = envelope.first()
                val inner = TbsLayout.signatureAlgorithm(tbs.asSequence().children)
                val algorithm = CertificateAlgorithm.read(inner = inner, outer = envelope[1])
                SignedCertificate(algorithm, tbs, envelope.last())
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

    fun signatureAlgorithm(tbs: List<Asn1Element>): Asn1Element {
        val hasVersion = tbs.firstOrNull()?.tag == versionTag
        val version = if (hasVersion) version(tbs.first()) else 0
        val fields = if (hasVersion) tbs.drop(1) else tbs
        requireCertificate(fields.size >= REQUIRED)
        val serial = fields.first()
        requireCertificate(serial.contentLengthLong in 1L..MAX_SERIAL_BYTES.toLong())
        val number = serial.asPrimitive().decodeToAsn1Integer()
        requireCertificate(number.sign == Asn1Integer.Sign.POSITIVE && !number.isZero())
        for (index in 1 until REQUIRED) {
            requireCertificate(fields[index].tag == Asn1Element.Tag.SEQUENCE)
        }
        optionalFields(fields.drop(REQUIRED), version)
        return fields[1]
    }

    private fun version(wrapper: Asn1Element): Int {
        val value = wrapper.asStructure().children.singleOrNull() ?: rejectCertificate()
        return value.asPrimitive().decodeToInt().also { requireCertificate(it in 1..VERSION_3) }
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
