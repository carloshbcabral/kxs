package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.internal.certificate.CertificateName
import kotlinxmlsigner.internal.certificate.PathCertificate
import kotlinxmlsigner.internal.certificate.certificateDer
import kotlinxmlsigner.internal.crypto.OCSP_KEY_HASH_BYTES
import kotlinxmlsigner.internal.crypto.matchesOcspKeyIdentifier

internal sealed interface OcspReferenceResponder {
    data class ByName(val nameDerHex: String) : OcspReferenceResponder

    data class ByKey(val keySha1Hex: String) : OcspReferenceResponder
}

/** Match a signed identifier to a candidate. A match alone conveys no authority. */
internal sealed interface OcspResponder {
    fun matches(signer: PathCertificate, checkpoint: () -> Unit): Boolean

    fun reference(): OcspReferenceResponder

    private class Name(private val value: Asn1Element) : OcspResponder {
        private val subject = certificateDer { CertificateName.read(value) }

        override fun matches(signer: PathCertificate, checkpoint: () -> Unit): Boolean {
            checkpoint()
            return subject == signer.subject
        }

        override fun reference() = OcspReferenceResponder.ByName(value.derEncoded.toHexString())
    }

    private class Key(private val hash: ByteArray) : OcspResponder {
        override fun matches(signer: PathCertificate, checkpoint: () -> Unit): Boolean =
            matchesOcspKeyIdentifier(
                expected = hash,
                subjectPublicKey = OcspSha256Request.subjectPublicKey(signer.envelope),
                checkpoint = checkpoint,
            )

        override fun reference() = OcspReferenceResponder.ByKey(hash.toHexString())
    }

    companion object {
        private val byName = ResponseDer.context(1uL, isConstructed = true)
        private val byKey = ResponseDer.context(2uL, isConstructed = true)

        fun read(data: Asn1Element): OcspResponder {
            val id =
                ResponseDer.sequence(data).firstOrNull()
                    ?: rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            val value = ResponseDer.single(ResponseDer.structure(id, id.tag).children)
            return when (id.tag) {
                byName -> {
                    Name(value)
                }
                byKey -> {
                    val hash =
                        ResponseDer.octets(
                            value,
                            OCSP_KEY_HASH_BYTES,
                            TimestampResponseRejection.INVALID_RESPONSE,
                        )
                    if (hash.size != OCSP_KEY_HASH_BYTES) {
                        rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
                    }
                    Key(hash)
                }
                else -> {
                    rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
                }
            }
        }
    }
}
