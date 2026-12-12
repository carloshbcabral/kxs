package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.internal.certificate.CertificateAlgorithm
import kotlinxmlsigner.internal.certificate.CertificateName
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.CertificateValidity
import kotlinxmlsigner.internal.certificate.CrlExtensions
import kotlinxmlsigner.internal.certificate.CrlReason
import kotlinxmlsigner.internal.certificate.certificateDer
import kotlinxmlsigner.internal.certificate.contextTag
import kotlinxmlsigner.internal.certificate.rejectCertificate
import kotlinxmlsigner.internal.certificate.rejectPath
import kotlinxmlsigner.internal.certificate.requireCertificate
import kotlinxmlsigner.internal.certificate.requireSupported
import kotlinxmlsigner.internal.crypto.checkDerBounds

internal const val DIRECT_CRL_BYTES = 131_072

internal data class CrlEntry(val date: Instant, val reason: CrlReason?)

/** Unauthenticated fields confined to the operation that owns the wire snapshot. */
internal data class DirectCrlWire(
    val issuer: CertificateName,
    val signed: ByteArray,
    val signature: ByteArray,
    val issued: Instant,
    val expires: Instant?,
    val entries: Map<String, CrlEntry>,
    val numberHex: String?,
)

internal object DirectCrlReader {
    private const val ENVELOPE_FIELDS = 3
    private const val MAX_ENTRY_FIELDS = 3
    private const val MAX_SERIAL_BYTES = 20
    private const val TREE_NODES = 8_192
    private const val TREE_DEPTH = 64
    private val limits = TimestampStructureLimits()
    private val times = setOf(Asn1Element.Tag.TIME_UTC, Asn1Element.Tag.TIME_GENERALIZED)

    fun read(bytes: ByteArray, checkpoint: () -> Unit): DirectCrlWire {
        if (bytes.size > DIRECT_CRL_BYTES) rejectPath(CertificatePathStatus.INPUT_LIMIT)
        requireCertificate(bytes.isNotEmpty())
        checkpoint()
        val root = certificateDer { Asn1Element.parse(bytes, limit = bytes.size.toLong()) }
        root.checkDerBounds(maxNodes = TREE_NODES, maxDepth = TREE_DEPTH, checkpoint = checkpoint) {
            rejectPath(CertificatePathStatus.INPUT_LIMIT)
        }
        checkWire(root, checkpoint)
        return certificateDer {
            requireCertificate(root.derEncoded.contentEquals(bytes))
            val fields = root.asSequence().children
            requireCertificate(fields.size == ENVELOPE_FIELDS)
            decode(fields, checkpoint)
        }
    }

    fun checkWire(root: Asn1Element, checkpoint: () -> Unit) {
        try {
            ResponseWireGuard.check(root, limits, checkpoint)
        } catch (failure: TimestampResponseException) {
            if (
                failure.reason == TimestampResponseRejection.DEPTH_LIMIT ||
                    failure.reason == TimestampResponseRejection.NODE_LIMIT
            ) {
                rejectPath(CertificatePathStatus.INPUT_LIMIT)
            }
            rejectCertificate()
        }
    }

    private fun decode(envelope: List<Asn1Element>, checkpoint: () -> Unit): DirectCrlWire {
        val tbs = envelope.first()
        val fields = tbs.asSequence().children
        val version = fields.firstOrNull()?.takeIf { it.tag == Asn1Element.Tag.INT }
        if (version != null) requireSupported(version.asPrimitive().decodeToInt() == 1)
        var index = if (version == null) 0 else 1
        val inner = fields.getOrNull(index++) ?: rejectCertificate()
        if (CertificateAlgorithm.read(inner, envelope[1]) != CertificateAlgorithm.RSA_SHA256) {
            rejectPath(CertificatePathStatus.UNSUPPORTED_ALGORITHM)
        }
        val issuer = CertificateName.read(fields.getOrNull(index++) ?: rejectCertificate())
        val issued = CertificateValidity.time(fields.getOrNull(index++) ?: rejectCertificate())
        val expires = fields.getOrNull(index)?.takeIf { it.tag in times }
        if (expires != null) index++
        val revoked = fields.getOrNull(index)?.takeIf { it.tag == Asn1Element.Tag.SEQUENCE }
        if (revoked != null) index++
        val extensions = fields.getOrNull(index)
        if (extensions != null) {
            requireCertificate(index == fields.lastIndex && extensions.tag == contextTag(0uL))
            requireSupported(version != null)
        }
        return DirectCrlWire(
            issuer = issuer,
            signed = tbs.derEncoded,
            signature = signatureBytes(envelope.last()),
            issued = issued,
            expires = expires?.let(CertificateValidity::time),
            entries = revoked?.let { entries(it, version != null, checkpoint) }.orEmpty(),
            numberHex =
                extensions?.let {
                    CrlExtensions.list(it, { value -> checkWire(value, checkpoint) }, checkpoint)
                },
        )
    }

    private fun signatureBytes(element: Asn1Element): ByteArray {
        requireCertificate(element.tag == Asn1Element.Tag.BIT_STRING)
        val signature = element.asPrimitive().asAsn1BitString()
        if (signature.numPaddingBits != 0.toByte() || signature.bitCarryingBytes.isEmpty()) {
            rejectPath(CertificatePathStatus.INVALID_SIGNATURE)
        }
        return signature.bitCarryingBytes
    }

    private fun entries(
        revoked: Asn1Element,
        versioned: Boolean,
        checkpoint: () -> Unit,
    ): Map<String, CrlEntry> {
        val rows = revoked.asSequence().children
        requireCertificate(rows.isNotEmpty())
        val entries = mutableMapOf<String, CrlEntry>()
        for (row in rows) {
            checkpoint()
            val fields = row.asSequence().children
            requireCertificate(fields.size in 2..MAX_ENTRY_FIELDS)
            val serial = serial(fields.first())
            requireCertificate(serial !in entries)
            val reason =
                fields.getOrNull(2)?.let { extensions ->
                    requireSupported(versioned)
                    CrlExtensions.entry(
                        extensions,
                        { value -> checkWire(value, checkpoint) },
                        checkpoint,
                    )
                }
            entries[serial] = CrlEntry(CertificateValidity.time(fields[1]), reason)
        }
        return entries
    }

    /** Match the complete positive DER integer, including any required sign octet. */
    fun serial(element: Asn1Element): String {
        requireCertificate(element.tag == Asn1Element.Tag.INT)
        requireCertificate(element.contentLengthLong in 1L..MAX_SERIAL_BYTES.toLong())
        val number = element.asPrimitive().decodeToAsn1Integer()
        requireCertificate(number.sign == Asn1Integer.Sign.POSITIVE && !number.isZero())
        requireCertificate(number.encodeToTlv().derEncoded.contentEquals(element.derEncoded))
        return element.derEncoded.toHexString()
    }
}
