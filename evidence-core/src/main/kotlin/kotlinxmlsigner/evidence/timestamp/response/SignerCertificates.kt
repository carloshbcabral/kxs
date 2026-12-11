package kotlinxmlsigner.evidence.timestamp.response

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal object SignerCertificates {
    private const val CERTIFICATE_FIELDS: Int = 3

    fun select(
        envelope: CmsEnvelope,
        ess: EssBinding,
        operation: ResponseOperation,
    ): CertificateCandidate {
        val supplied = envelope.certificates + operation.certificates
        if (supplied.isEmpty()) {
            rejectResponse(TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE)
        }
        val factory =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                CertificateFactory.getInstance("X.509")
            }
        var selected: CertificateCandidate? = null
        var isSidFound = false
        for (bytes in supplied) {
            operation.checkpoint()
            val candidate = read(bytes, factory, operation)
            if (SignerCertificateIdentity.matchesSid(envelope.signer.sid, candidate, operation)) {
                isSidFound = true
                val hash = ResponseAlgorithms.hash(ess.algorithm, candidate.der)
                if (
                    MessageDigest.isEqual(hash, ess.hash) &&
                        SignerCertificateIdentity.matchesEss(ess, candidate)
                ) {
                    val previous = selected
                    if (previous != null && !previous.der.contentEquals(candidate.der)) {
                        rejectResponse(TimestampResponseRejection.AMBIGUOUS_SIGNER_CERTIFICATE)
                    }
                    selected = candidate
                }
            }
        }
        operation.checkpoint()
        return selected
            ?: rejectResponse(
                if (isSidFound) {
                    TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH
                } else {
                    TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE
                },
            )
    }

    private fun read(
        bytes: ByteArray,
        factory: CertificateFactory,
        operation: ResponseOperation,
    ): CertificateCandidate {
        val tree =
            ResponseDer.parse(
                bytes = bytes,
                limits = operation.limits,
                checkpoint = operation.checkpoint,
                budget = operation.budget,
            )
        val fields = ResponseDer.sequence(tree)
        if (fields.size != CERTIFICATE_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val tbs = ResponseDer.sequence(fields.first())
        val spki =
            try {
                ResponseCertificateLayout.subjectPublicKeyInfo(tbs, operation.checkpoint)
            } catch (failure: CertificateLayoutException) {
                rejectResponse(
                    if (failure.fault == CertificateLayoutFault.EXPLICIT_DEFAULT) {
                        TimestampResponseRejection.INVALID_DER
                    } else {
                        TimestampResponseRejection.INVALID_RESPONSE
                    },
                )
            }
        val extensions = ResponseCertificateExtensions.read(tbs, operation)
        val stream = ByteArrayInputStream(bytes)
        val certificate =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                factory.generateCertificate(stream)
            }
        if (certificate !is X509Certificate || stream.available() != 0) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val canonical =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) { certificate.encoded }
        if (!canonical.contentEquals(bytes)) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        return CertificateCandidate(
            der = bytes,
            certificate = certificate,
            subjectPublicKeyInfo = spki,
            extensions = extensions,
        )
    }
}
