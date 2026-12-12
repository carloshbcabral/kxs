package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.certificate.CertificateExtensions
import kotlinxmlsigner.internal.certificate.CertificateName
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.CertificateValidity
import kotlinxmlsigner.internal.certificate.ExtensionProblem
import kotlinxmlsigner.internal.certificate.PathFailure
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.crypto.PublicKeyShape
import kotlinxmlsigner.internal.crypto.SoftwareKeyPolicy
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

internal data class CmsSubjectIdentity(
    val name: CertificateName,
    val extensions: CertificateExtensions,
    val ski: ByteArray?,
)

/** Operation-local identity and strictly admitted subject key. No issuer trust is implied. */
internal class CmsCertificate
private constructor(
    val der: ByteArray,
    val issuer: CertificateName,
    val subject: CmsSubjectIdentity,
    val serial: Asn1Element,
    val spki: Asn1Element,
    val shape: PublicKeyShape,
) {
    val ski: ByteArray?
        get() = subject.ski

    companion object {
        private const val ISSUER = 2
        private const val VALIDITY = 3
        private const val SUBJECT = 4
        private const val PUBLIC_KEY = 5
        private const val SUBJECT_KEY_ID = "2.5.29.14"

        fun read(bytes: ByteArray, operation: ResponseOperation): CmsCertificate {
            val envelope =
                SignedCertificate.read(
                    snapshot = bytes,
                    checkpoint = operation.checkpoint,
                    inspect = operation::inspect,
                    onInvalidDer = { rejectResponse(TimestampResponseRejection.INVALID_DER) },
                ) {
                    rejectResponse(TimestampResponseRejection.MATERIALIZATION_LIMIT)
                }
            val fields = envelope.fields
            if (envelope.signatureBytes().isEmpty()) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            CertificateValidity.read(fields[VALIDITY])
            val subject = CertificateName.read(fields[SUBJECT])
            val extensions =
                CertificateExtensions.read(
                    fields = fields,
                    checkpoint = operation.checkpoint,
                    inspect = operation::inspect,
                    onInvalidDer = { rejectResponse(TimestampResponseRejection.INVALID_DER) },
                    onInvalid = ::rejectExtension,
                )
            val ski =
                extensions[SUBJECT_KEY_ID]?.let { identifier ->
                    val value =
                        ResponseDer.octets(
                            identifier,
                            CERTIFICATE_BYTES,
                            TimestampResponseRejection.CERTIFICATE_LIMIT,
                        )
                    if (value.isEmpty()) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
                    value
                }
            val spki = fields[PUBLIC_KEY]
            val shape =
                try {
                    SoftwareKeyPolicy(XmlSignatureRsaPolicy(), operation.checkpoint)
                        .publicKey(spki = spki.derEncoded, inspectRsa = operation::inspect)
                } catch (failure: SignatureOperationException) {
                    rethrowProviderAbort(failure)
                    rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
                }
            return CmsCertificate(
                der = bytes,
                subject = CmsSubjectIdentity(subject, extensions, ski),
                issuer = CertificateName.read(fields[ISSUER]),
                serial = fields.first(),
                spki = spki,
                shape = shape,
            )
        }
    }
}

private fun rejectExtension(problem: ExtensionProblem): Nothing =
    rejectResponse(
        when (problem) {
            ExtensionProblem.PURPOSE -> TimestampResponseRejection.INVALID_TSA_PURPOSE
            ExtensionProblem.KEY_USAGE -> TimestampResponseRejection.INVALID_TSA_KEY_USAGE
            ExtensionProblem.NON_CANONICAL -> TimestampResponseRejection.INVALID_DER
        },
    )

private fun ResponseOperation.inspect(root: Asn1Element) {
    ResponseWireGuard.check(
        root = root,
        limits = limits.structure,
        checkpoint = checkpoint,
        budget = budget,
    )
}

internal object CmsCertificates {
    /** Bound and snapshot every supplied entry before invoking any callback. */
    fun capture(
        supplied: List<ByteArray>,
        limits: TimestampCertificateLimits,
        budget: PairedTimestampBudget?,
        checkpoint: () -> Unit = {},
    ): List<ByteArray> {
        checkpoint()
        if (supplied.size > limits.maxCertificates) {
            rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
        }
        val snapshots = mutableListOf<ByteArray>()
        var total = 0L
        for (bytes in supplied) {
            checkpoint()
            total += bytes.size
            if (
                snapshots.size >= limits.maxCertificates ||
                    bytes.size > limits.maxCertificateBytes ||
                    total > limits.maxTotalCertificateBytes
            ) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
            budget?.admitCertificate(bytes.size)
            snapshots.add(bytes.copyOf())
        }
        checkpoint()
        return snapshots
    }

    fun select(token: ParsedCmsToken, operation: ResponseOperation): CmsCertificate =
        try {
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                selectUnique(token, operation)
            }
        } catch (failure: PathFailure) {
            if (failure.status == CertificatePathStatus.INPUT_LIMIT) {
                rejectResponse(TimestampResponseRejection.MATERIALIZATION_LIMIT)
            }
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }

    private fun selectUnique(token: ParsedCmsToken, operation: ResponseOperation): CmsCertificate {
        val envelope = token.envelope
        val binding = token.attributes.ess
        var selected: CmsCertificate? = null
        var missing = TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE
        for (bytes in envelope.certificates + operation.certificates) {
            operation.checkpoint()
            val certificate = CmsCertificate.read(bytes, operation)
            if (certificate.matchesSid(envelope.signer.sid, operation)) {
                missing = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH
                if (
                    operation.matchesHash(
                        algorithm = binding.algorithm,
                        input = bytes,
                        expected = binding.hash,
                    ) && certificate.matchesEss(binding)
                ) {
                    if (selected != null && !selected.der.contentEquals(bytes)) {
                        rejectResponse(TimestampResponseRejection.AMBIGUOUS_SIGNER_CERTIFICATE)
                    }
                    selected = certificate
                }
            }
        }
        operation.checkpoint()
        return selected ?: rejectResponse(missing)
    }
}
