package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.internal.certificate.ALT_NAME
import kotlinxmlsigner.internal.certificate.CertificateName
import kotlinxmlsigner.internal.certificate.PathFailure

/** The selected certificate authorizes a timestamp signature only. Path trust is independent. */
internal object TsaCertificatePolicy {
    private const val TSA_EKU = "1.3.6.1.5.5.7.3.8"
    private const val EKU = "2.5.29.37"
    private const val DIRECTORY_NAME = 4uL
    private const val CERTIFICATE_SIGNING_BIT = 5

    fun check(candidate: CmsCertificate, tsa: Asn1Element?, checkpoint: () -> Unit) {
        val extensions = candidate.subject.extensions
        if (!extensions.hasOnlyUsageConstraints()) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION)
        }
        if (
            extensions.isCa || !extensions.isCritical(EKU) || extensions.purposes != setOf(TSA_EKU)
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        extensions.keyUsage()?.let { usage ->
            val isSigningAllowed = usage.getOrNull(0) == true || usage.getOrNull(1) == true
            if (!isSigningAllowed || usage.getOrNull(CERTIFICATE_SIGNING_BIT) == true) {
                rejectResponse(TimestampResponseRejection.INVALID_TSA_KEY_USAGE)
            }
        }
        if (tsa != null) matchName(tsa, candidate, checkpoint)
    }

    private fun matchName(name: Asn1Element, candidate: CmsCertificate, checkpoint: () -> Unit) {
        val tag = ResponseDer.context(DIRECTORY_NAME, isConstructed = true)
        if (name.tag != tag) rejectResponse(TimestampResponseRejection.UNSUPPORTED_TSA_NAME)
        val principal = directoryName(name)
        if (principal == candidate.subject.name) return
        val alternatives = candidate.subject.extensions[ALT_NAME]
        if (alternatives != null) {
            for (entry in ResponseDer.sequence(alternatives)) {
                checkpoint()
                if (entry.tag == tag && directoryName(entry) == principal) return
            }
        }
        rejectResponse(TimestampResponseRejection.TSA_NAME_MISMATCH)
    }

    private fun directoryName(name: Asn1Element): CertificateName =
        try {
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                CertificateName.read(ResponseDer.single(name.asStructure().children))
            }
        } catch (_: PathFailure) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
}
