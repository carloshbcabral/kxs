package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

internal object TsaCertificatePolicy {
    private const val TSA_EKU: String = "1.3.6.1.5.5.7.3.8"
    private const val DIRECTORY_NAME: ULong = 4uL
    private const val CERTIFICATE_SIGNING_BIT: Int = 5
    private val supportedCritical =
        setOf(EKU_EXTENSION, KEY_USAGE_EXTENSION, BASIC_CONSTRAINTS_EXTENSION)

    fun check(candidate: CertificateCandidate, tsa: Asn1Element?) {
        val certificate = candidate.certificate
        val extensions = candidate.extensions
        val critical = extensions.critical
        extensionAgreement(certificate, extensions)
        if (
            critical.any { it !in supportedCritical } ||
                certificate.hasUnsupportedCriticalExtension()
        ) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION)
        }
        purpose(certificate, extensions)
        usage(certificate, extensions.purpose.keyUsage)
        if (tsa != null) {
            matchName(tsa, certificate)
        }
    }

    private fun extensionAgreement(
        certificate: X509Certificate,
        extensions: NativeCertificateExtensions,
    ) {
        val actualCritical: Set<String> = certificate.criticalExtensionOIDs ?: emptySet()
        if (extensions.critical != actualCritical) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        for (oid in supportedCritical) {
            if ((certificate.getExtensionValue(oid) != null) != (oid in extensions.oids)) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
        }
    }

    private fun purpose(certificate: X509Certificate, extensions: NativeCertificateExtensions) {
        val eku =
            responseSecurity(TimestampResponseRejection.INVALID_TSA_PURPOSE) {
                certificate.extendedKeyUsage
            }
        if (eku == null || eku != listOf(TSA_EKU) || eku != extensions.purpose.extendedKeyUsage) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
        if (
            EKU_EXTENSION !in extensions.critical ||
                extensions.purpose.isCertificateAuthority ||
                certificate.basicConstraints >= 0
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_PURPOSE)
        }
    }

    private fun usage(certificate: X509Certificate, nativeUsage: BooleanArray?) {
        val usage = certificate.keyUsage
        if ((usage == null) != (nativeUsage == null)) {
            rejectResponse(TimestampResponseRejection.INVALID_TSA_KEY_USAGE)
        }
        if (usage != null && nativeUsage != null) {
            val isDifferent = usage.indices.any { usage[it] != (nativeUsage.getOrNull(it) == true) }
            val isNativeDifferent =
                nativeUsage.indices.any { nativeUsage[it] != (usage.getOrNull(it) == true) }
            // A leaf TSA certificate cannot assert certificate-signing usage (RFC5280 4.2.1.9).
            val isDisallowed =
                (usage.getOrNull(0) != true && usage.getOrNull(1) != true) ||
                    usage.getOrNull(CERTIFICATE_SIGNING_BIT) == true
            if (isDifferent || isNativeDifferent || isDisallowed) {
                rejectResponse(TimestampResponseRejection.INVALID_TSA_KEY_USAGE)
            }
        }
    }

    private fun matchName(name: Asn1Element, certificate: X509Certificate) {
        if (name.tag != ResponseDer.context(DIRECTORY_NAME, isConstructed = true)) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_TSA_NAME)
        }
        val principal =
            SignerCertificateIdentity.name(ResponseDer.single(name.asStructure().children))
        if (principal == certificate.subjectX500Principal) return
        val alternatives =
            responseSecurity(TimestampResponseRejection.TSA_NAME_MISMATCH) {
                certificate.subjectAlternativeNames
            }
        for (alternative in alternatives.orEmpty()) {
            if (matchesAlternative(principal, alternative)) {
                return
            }
        }
        rejectResponse(TimestampResponseRejection.TSA_NAME_MISMATCH)
    }

    private fun matchesAlternative(principal: X500Principal, alternative: List<*>): Boolean {
        if (alternative.getOrNull(0) != DIRECTORY_NAME.toInt()) {
            return false
        }
        val value = alternative.getOrNull(1)
        return responseNative(TimestampResponseRejection.TSA_NAME_MISMATCH) {
            when (value) {
                is ByteArray -> principal == X500Principal(value)
                is String -> principal == X500Principal(value)
                else -> false
            }
        }
    }
}
