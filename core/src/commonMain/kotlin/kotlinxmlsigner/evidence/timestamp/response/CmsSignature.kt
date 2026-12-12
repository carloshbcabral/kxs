package kotlinxmlsigner.evidence.timestamp.response

import kotlinxmlsigner.internal.certificate.CertificateAlgorithm
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.SignatureScheme
import kotlinxmlsigner.internal.crypto.acceptsSignature
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

internal object CmsSignature {
    fun verify(
        token: ParsedCmsToken,
        certificate: CmsCertificate,
        operation: ResponseOperation,
        primitives: SignaturePrimitives,
    ) {
        val signer = token.envelope.signer
        val scheme = scheme(signer, certificate)
        if (scheme.curve != null) {
            val element =
                ResponseDer.parse(
                    bytes = signer.signature,
                    limits = operation.limits,
                    checkpoint = operation.checkpoint,
                    budget = operation.budget,
                )
            ResponseDer.sequence(element)
        }
        val isValid =
            try {
                operation.checkpoint()
                if (!certificate.shape.acceptsSignature(signer.signature, operation.checkpoint)) {
                    rejectResponse(TimestampResponseRejection.INVALID_SIGNATURE)
                }
                val spki = certificate.spki.derEncoded
                OptimalSignatures.checkPublicKey(spki, certificate.shape, operation.checkpoint)
                primitives.verify(
                    scheme = scheme,
                    spki = spki,
                    input = token.attributes.signatureInput,
                    signature = signer.signature,
                    checkpoint = operation.checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                rethrowProviderAbort(failure)
                rejectResponse(translate(failure.reason))
            }
        operation.checkpoint()
        if (!isValid) rejectResponse(TimestampResponseRejection.INVALID_SIGNATURE)
    }

    private fun scheme(signer: CmsSigner, certificate: CmsCertificate): SignatureScheme {
        val identifier = signer.signatureAlgorithm
        val digest = ResponseAlgorithms.sha2(signer.digest)
        val method = CertificateAlgorithm.entries.firstOrNull { it.oid == identifier.oid }
        if (method == null && identifier.oid != RSA_OID) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        if (method != null && method.digest != digest) {
            rejectResponse(TimestampResponseRejection.ALGORITHM_MISMATCH)
        }
        val isEc = method?.isEcdsa == true
        if (isEc) {
            if (identifier.parameters != null) {
                rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
            }
        } else {
            ResponseAlgorithms.nullOrAbsent(identifier)
        }
        val curve = certificate.shape.curve
        if (isEc != (curve != null)) rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        return SignatureScheme(digest, curve)
    }

    private fun translate(reason: SignatureRejection): TimestampResponseRejection =
        when {
            reason == SignatureRejection.ALGORITHM_UNAVAILABLE ->
                TimestampResponseRejection.UNSUPPORTED_ALGORITHM
            reason == SignatureRejection.KEY_UNUSABLE -> TimestampResponseRejection.DISALLOWED_KEY
            else -> TimestampResponseRejection.PROVIDER_FAILURE
        }
}
