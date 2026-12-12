package kotlinxmlsigner.internal.certificate

import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.crypto.MAX_SPKI_BYTES
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.PublicKeyShape
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.SignatureScheme
import kotlinxmlsigner.internal.crypto.SoftwareKeyPolicy
import kotlinxmlsigner.internal.crypto.acceptsSignature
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
        return verifyBytes(
            algorithm = algorithm,
            issuer = issuer,
            shape = shape,
            input = certificate.signedBytes(),
            signature = certificate.signatureBytes(),
        )
    }

    /** Direct CRLs and OCSP responses share this fixed signature profile. */
    fun verifyRsaSha256(issuer: ByteArray, input: ByteArray, signature: ByteArray): Boolean {
        val algorithm = CertificateAlgorithm.RSA_SHA256
        return verifyBytes(
            algorithm = algorithm,
            issuer = issuer,
            shape = issuerShape(issuer, algorithm),
            input = input,
            signature = signature,
        )
    }

    private fun verifyBytes(
        algorithm: CertificateAlgorithm,
        issuer: ByteArray,
        shape: PublicKeyShape,
        input: ByteArray,
        signature: ByteArray,
    ): Boolean {
        checkEncoding(signature, shape)
        checkpoint()
        val isValid =
            try {
                primitives.verify(
                    scheme = SignatureScheme(algorithm.digest, shape.curve),
                    spki = issuer,
                    input = input,
                    signature = signature,
                    checkpoint = checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                rethrowProviderAbort(failure)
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
        val isCanonical =
            try {
                shape.acceptsSignature(signature, checkpoint)
            } catch (failure: SignatureOperationException) {
                rethrowProviderAbort(failure)
                rejectCertificate(CertificateSignatureRejection.PROVIDER_FAILURE)
            }
        if (!isCanonical) {
            rejectCertificate(CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING)
        }
    }
}
