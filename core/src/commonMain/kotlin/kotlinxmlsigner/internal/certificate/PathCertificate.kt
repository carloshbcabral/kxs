package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.SoftwareKeyPolicy

/** Operation-local material. Only the issuer SPKI is passed to signature verification. */
internal class PathCertificate
private constructor(
    val envelope: SignedCertificate,
    val extensions: CertificateExtensions,
    private val signature: CertificateAlgorithm?,
    val isEcKey: Boolean,
) {
    val issuer = certificateDer { CertificateName.read(envelope.fields[ISSUER]) }
    val validity = certificateDer { CertificateValidity.read(envelope.fields[VALIDITY]) }
    val subject = certificateDer { CertificateName.read(envelope.fields[SUBJECT]) }
    val spki = envelope.fields[PUBLIC_KEY].derEncoded
    val isSelfIssued = issuer == subject

    fun canUse(issuer: PathCertificate): Boolean = signature?.isEcdsa == issuer.isEcKey

    companion object {
        private const val ISSUER = 2
        private const val VALIDITY = 3
        private const val SUBJECT = 4
        private const val PUBLIC_KEY = 5

        fun read(
            bytes: ByteArray,
            isAnchor: Boolean,
            checkpoint: () -> Unit,
            inspect: (Asn1Element) -> Unit = {},
        ): PathCertificate {
            val envelope =
                SignedCertificate.read(bytes, checkpoint, inspect) {
                    rejectPath(CertificatePathStatus.INPUT_LIMIT)
                }
            val signature = if (isAnchor) null else envelope.algorithm
            requireCertificate(envelope.signatureBytes().isNotEmpty())
            val extensions = CertificateExtensions.read(envelope.fields, checkpoint, inspect)
            val spki = envelope.fields[PUBLIC_KEY].derEncoded
            val policy = SoftwareKeyPolicy(XmlSignatureRsaPolicy(), checkpoint)
            val shape = policy.publicKey(spki)
            val certificate =
                PathCertificate(
                    envelope = envelope,
                    extensions = extensions,
                    signature = signature,
                    isEcKey = shape.curve != null,
                )
            OptimalSignatures.checkPublicKey(spki, shape, checkpoint)
            return certificate
        }
    }
}
