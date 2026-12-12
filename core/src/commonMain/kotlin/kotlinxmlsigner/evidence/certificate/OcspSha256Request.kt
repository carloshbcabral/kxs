package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.internal.certificate.PathCertificate
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.certificateDer
import kotlinxmlsigner.internal.certificate.requireCertificate
import kotlinxmlsigner.internal.crypto.KeyDer
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.Sha2

/** RFC 6960 section 4.1.1. Hash the target's exact issuer Name and the issuer's key bits. */
internal object OcspSha256Request {
    private const val ISSUER = 2
    private const val PUBLIC_KEY = 5
    private val limits = TimestampStructureLimits()

    fun encode(
        targetCertificate: ByteArray,
        issuerCertificate: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray =
        certificateId(targetCertificate, issuerCertificate, checkpoint).encodeRequest().also {
            checkpoint()
        }

    /** Both arrays are operation-owned snapshots. No certificate signature is verified here. */
    fun certificateId(
        targetCertificate: ByteArray,
        issuerCertificate: ByteArray,
        checkpoint: () -> Unit,
    ): OcspSha256CertId =
        certificateId(
            target = certificate(targetCertificate, checkpoint),
            issuer = certificate(issuerCertificate, checkpoint),
            checkpoint = checkpoint,
        )

    private fun certificate(bytes: ByteArray, checkpoint: () -> Unit): SignedCertificate {
        val admitted =
            PathCertificate.read(bytes = bytes, isAnchor = false, checkpoint = checkpoint) { root ->
                ResponseWireGuard.check(root, limits, checkpoint)
            }
        return admitted.envelope
    }

    /** Reuse the two admitted envelopes during response authentication. */
    fun certificateId(
        target: SignedCertificate,
        issuer: SignedCertificate,
        checkpoint: () -> Unit,
    ): OcspSha256CertId {
        val serial = certificateDer {
            val field = target.fields.first()
            val number = field.asPrimitive().decodeToAsn1Integer()
            requireCertificate(number.encodeToTlv().derEncoded.contentEquals(field.derEncoded))
            number
        }
        val name = target.fields[ISSUER].derEncoded
        val key = subjectPublicKey(issuer)
        val digests = ReferenceDigests(checkpoint = checkpoint)
        return OcspSha256CertId(
            serial = serial,
            nameHash = digests.digest(Sha2.SHA_256, name),
            keyHash = digests.digest(Sha2.SHA_256, key),
        )
    }

    /** Only the payload of the admitted SPKI BIT STRING participates in OCSP key hashes. */
    fun subjectPublicKey(certificate: SignedCertificate): ByteArray {
        val fields = certificateDer { certificate.fields[PUBLIC_KEY].asSequence().children }
        requireCertificate(fields.size == 2)
        return KeyDer.bits(fields.last())
    }
}

internal class OcspSha256CertId(
    private val serial: Asn1Integer,
    private val nameHash: ByteArray,
    private val keyHash: ByteArray,
) {
    fun matches(nameHash: ByteArray, keyHash: ByteArray, serialDer: ByteArray): Boolean =
        this.nameHash.contentEquals(nameHash) &&
            this.keyHash.contentEquals(keyHash) &&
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
