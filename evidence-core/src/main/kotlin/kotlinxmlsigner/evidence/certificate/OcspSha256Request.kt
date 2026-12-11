package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.parse
import java.security.MessageDigest
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateLayout
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits

/** Builds one unsigned OCSP request from a caller-selected target and issuer. */
internal object OcspSha256Request {
    private const val CERTIFICATE_FIELDS: Int = 3
    private const val SERIAL_LIMIT: Long = 20
    private const val ISSUER_NAME_INDEX: Int = 2
    private const val SPKI_FIELDS: Int = 2
    private val wireLimits = TimestampStructureLimits(maxDepth = WIRE_DEPTH, maxNodes = WIRE_NODES)
    private val versionTag =
        Asn1Element.Tag(0uL, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

    fun encode(
        targetCertificate: ByteArray,
        issuerCertificate: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray =
        certificateId(targetCertificate, issuerCertificate, checkpoint).encodeRequest().also {
            checkpoint()
        }

    fun certificateId(
        targetCertificate: ByteArray,
        issuerCertificate: ByteArray,
        checkpoint: () -> Unit,
    ): OcspSha256CertId {
        val target = certificateFields(targetCertificate, checkpoint)
        val targetFields = if (target.first().tag == versionTag) target.drop(1) else target
        val serialField = targetFields.first().asPrimitive()
        require(serialField.contentLengthLong <= SERIAL_LIMIT) { "OCSP serial exceeds 20 octets." }
        val serial = serialField.decodeToAsn1Integer()
        require(serial.sign == Asn1Integer.Sign.POSITIVE && !serial.isZero()) {
            "OCSP target requires a positive serial."
        }
        val issuer = certificateFields(issuerCertificate, checkpoint)
        val issuerKey = issuerPublicKey(issuer, checkpoint)
        val digest = MessageDigest.getInstance("SHA-256")
        val nameHash = digest.digest(targetFields[ISSUER_NAME_INDEX].derEncoded)
        val keyHash = digest.digest(issuerKey)
        checkpoint()
        return OcspSha256CertId(serial, nameHash, keyHash)
    }

    private fun certificateFields(bytes: ByteArray, checkpoint: () -> Unit): List<Asn1Element> {
        require(bytes.isNotEmpty() && bytes.size <= CERTIFICATE_BYTES) {
            "OCSP certificate size is out of bounds."
        }
        checkpoint()
        val root = Asn1Element.parse(bytes, limit = bytes.size.toLong())
        ResponseWireGuard.check(root, wireLimits, checkpoint)
        require(root.derEncoded.contentEquals(bytes)) { "OCSP certificate must be one DER value." }
        val fields = root.asSequence().children
        require(fields.size == CERTIFICATE_FIELDS && fields[1].tag == Asn1Element.Tag.SEQUENCE) {
            "Invalid OCSP certificate envelope."
        }
        require(fields.last().tag == Asn1Element.Tag.BIT_STRING) {
            "Invalid OCSP certificate signature field."
        }
        val tbs = fields.first().asSequence().children
        ResponseCertificateLayout.subjectPublicKeyInfo(tbs, checkpoint)
        return tbs
    }

    private fun issuerPublicKey(tbs: List<Asn1Element>, checkpoint: () -> Unit): ByteArray {
        val spki = ResponseCertificateLayout.subjectPublicKeyInfo(tbs, checkpoint)
        val fields = spki.asSequence().children
        require(fields.size == SPKI_FIELDS && fields.first().tag == Asn1Element.Tag.SEQUENCE) {
            "Invalid OCSP issuer public key info."
        }
        val bits = fields.last().asPrimitive().asAsn1BitString()
        require(bits.numPaddingBits == 0.toByte() && bits.bitCarryingBytes.isNotEmpty()) {
            "OCSP issuer key must be nonempty and byte-aligned."
        }
        return bits.bitCarryingBytes
    }
}

internal class OcspSha256CertId(
    private val serial: Asn1Integer,
    private val nameHash: ByteArray,
    private val keyHash: ByteArray,
) {
    fun matches(nameHash: ByteArray, keyHash: ByteArray, serialDer: ByteArray): Boolean =
        MessageDigest.isEqual(this.nameHash, nameHash) &&
            MessageDigest.isEqual(this.keyHash, keyHash) &&
            Asn1.Int(serial).derEncoded.contentEquals(serialDer)

    fun encodeRequest(): ByteArray {
        val certId = Asn1.Sequence {
            +Asn1.Sequence { +sha256Oid }
            +Asn1.OctetString(nameHash)
            +Asn1.OctetString(keyHash)
            +Asn1.Int(serial)
        }
        val request = Asn1.Sequence { +certId }
        val requestList = Asn1.Sequence { +request }
        val tbsRequest = Asn1.Sequence { +requestList }
        val envelope = Asn1.Sequence { +tbsRequest }
        check(envelope.overallLengthLong <= REQUEST_LIMIT) {
            "OCSP request exceeds its fixed bound."
        }
        return envelope.derEncoded
    }

    private companion object {
        const val REQUEST_LIMIT: Long = 128
        val sha256Oid = ObjectIdentifier("2.16.840.1.101.3.4.2.1")
    }
}
