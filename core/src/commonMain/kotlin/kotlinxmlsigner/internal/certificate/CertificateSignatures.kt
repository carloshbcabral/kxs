package kotlinxmlsigner.internal.certificate

import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.crypto.MAX_SPKI_BYTES
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.PublicKeyShape
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.SignatureScheme
import kotlinxmlsigner.internal.crypto.SoftwareKeyPolicy
import kotlinxmlsigner.internal.signature.EcdsaFormatException
import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

/** Checks the issuer signature only. The caller must independently establish issuer trust. */
internal class CertificateSignatures(
    private val primitives: SignaturePrimitives = OptimalSignatures,
    private val checkpoint: () -> Unit,
) {
    private val keys = SoftwareKeyPolicy(XmlSignatureRsaPolicy(), checkpoint)

    fun verify(certificateDer: ByteArray, issuerSpki: ByteArray): Boolean {
        requireCertificate(certificateDer.size in 1..SignedCertificate.MAX_BYTES)
        if (issuerSpki.size !in 1..MAX_SPKI_BYTES) {
            rejectCertificate(CertificateSignatureRejection.INVALID_ISSUER_KEY)
        }
        val snapshot = certificateDer.copyOf()
        val issuer = issuerSpki.copyOf()
        val certificate = SignedCertificate.read(snapshot, checkpoint)
        return verifySigned(certificate, issuer)
    }

    /** Both certificate and key belong to an already captured operation. */
    fun verifySigned(certificate: SignedCertificate, issuer: ByteArray): Boolean {
        val algorithm = certificate.algorithm
        val shape = issuerShape(issuer, algorithm)
        val signature = certificate.signatureBytes()
        checkEncoding(signature, shape)
        checkpoint()
        val isValid =
            try {
                primitives.verify(
                    scheme = SignatureScheme(algorithm.digest, shape.curve),
                    spki = issuer,
                    input = certificate.signedBytes(),
                    signature = signature,
                    checkpoint = checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                if (failure.reason == SignatureRejection.KEY_UNUSABLE) {
                    rejectCertificate(CertificateSignatureRejection.INVALID_ISSUER_KEY)
                }
                if (failure.reason == SignatureRejection.ALGORITHM_UNAVAILABLE) {
                    rejectCertificate(CertificateSignatureRejection.ALGORITHM_UNAVAILABLE)
                }
                rejectCertificate(CertificateSignatureRejection.PROVIDER_FAILURE)
            }
        checkpoint()
        return isValid
    }

    private fun issuerShape(issuer: ByteArray, algorithm: CertificateAlgorithm): PublicKeyShape =
        try {
            keys.publicKey(issuer, algorithm.isEcdsa)
        } catch (failure: SignatureOperationException) {
            rethrowProviderAbort(failure)
            rejectCertificate(CertificateSignatureRejection.INVALID_ISSUER_KEY)
        }

    private fun checkEncoding(signature: ByteArray, shape: PublicKeyShape) {
        val curve = shape.curve
        val isCanonical =
            if (curve == null) {
                signature.size == shape.width
            } else {
                try {
                    val raw = EcdsaSignatureFormat.toXml(signature, curve, checkpoint = checkpoint)
                    EcdsaSignatureFormat.toDer(raw, curve, checkpoint = checkpoint)
                        .contentEquals(signature)
                } catch (failure: EcdsaFormatException) {
                    rethrowProviderAbort(failure)
                    if (failure.reason == EcdsaFormatRejection.NATIVE_FAILURE) {
                        rejectCertificate(CertificateSignatureRejection.PROVIDER_FAILURE)
                    }
                    false
                }
            }
        if (!isCanonical) {
            rejectCertificate(CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING)
        }
    }
}
