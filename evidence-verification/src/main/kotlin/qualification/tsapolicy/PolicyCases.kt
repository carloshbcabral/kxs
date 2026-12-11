package qualification.tsapolicy

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.response.CertificateCandidate
import kotlinxmlsigner.evidence.timestamp.response.EKU_EXTENSION
import kotlinxmlsigner.evidence.timestamp.response.ExpectedTimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.NativeCertificateExtensions
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateExtensions
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateLayout
import kotlinxmlsigner.evidence.timestamp.response.ResponseOperation
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TsaCertificatePolicy
import qualification.evidence.EvidenceObservations

private const val DIRECTORY_NAME_TAG = 4uL
private const val NATIVE_ADDITIONAL_USAGE_INDEX = 11
private const val NATIVE_ADDITIONAL_USAGE_SIZE = NATIVE_ADDITIONAL_USAGE_INDEX + 1

internal fun EvidenceObservations.verifyTimestampPolicy(der: ByteArray) {
    val certificate = candidate(der)
    observed("P01-actual-tsa-certificate") { TsaCertificatePolicy.check(certificate, null) }
    observed("P02-actual-tsa-directory-name") {
        val name = Asn1Element.parse(certificate.certificate.subjectX500Principal.encoded)
        TsaCertificatePolicy.check(certificate, Asn1.ExplicitlyTagged(DIRECTORY_NAME_TAG) { +name })
    }
    observed("P03-unrelated-directory-name") {
        val name = Asn1Element.parse(certificate.certificate.issuerX500Principal.encoded)
        rejects(TimestampResponseRejection.TSA_NAME_MISMATCH) {
            TsaCertificatePolicy.check(
                certificate,
                Asn1.ExplicitlyTagged(DIRECTORY_NAME_TAG) { +name },
            )
        }
    }
    verifyModelAgreement(certificate)
    verifyExtensionLayouts()
    verifyTimestampTime()
    verifyScalarBoundaries(operation())
}

private fun candidate(der: ByteArray): CertificateCandidate {
    val certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
            as X509Certificate
    val envelope = Asn1Element.parse(der) as Asn1Sequence
    val tbs = (envelope.children.first() as Asn1Sequence).children
    return CertificateCandidate(
        der = der,
        certificate = certificate,
        subjectPublicKeyInfo = ResponseCertificateLayout.subjectPublicKeyInfo(tbs) {},
        extensions = ResponseCertificateExtensions.read(tbs, operation()),
    )
}

private fun EvidenceObservations.verifyModelAgreement(candidate: CertificateCandidate) {
    val extensions = candidate.extensions
    val purpose = extensions.purpose
    observed("P04-critical-sets-disagree") {
        checkPolicy(
            candidate,
            extensions.copy(critical = emptySet()),
            TimestampResponseRejection.INVALID_RESPONSE,
        )
    }
    observed("P05-extension-presence-disagrees") {
        checkPolicy(
            candidate,
            extensions.copy(oids = extensions.oids - EKU_EXTENSION),
            TimestampResponseRejection.INVALID_RESPONSE,
        )
    }
    observed("P06-native-purpose-disagrees") {
        checkPolicy(
            candidate,
            extensions.copy(purpose = purpose.copy(extendedKeyUsage = emptyList())),
            TimestampResponseRejection.INVALID_TSA_PURPOSE,
        )
    }
    observed("P07-native-ca-disagrees") {
        checkPolicy(
            candidate,
            extensions.copy(purpose = purpose.copy(isCertificateAuthority = true)),
            TimestampResponseRejection.INVALID_TSA_PURPOSE,
        )
    }
    observed("P08-native-usage-absent") {
        checkUsage(candidate, null)
    }
    observed("P09-provider-usage-missing-from-native") {
        checkUsage(candidate, booleanArrayOf(false))
    }
    observed("P10-native-usage-missing-from-provider") {
        val actual = checkNotNull(purpose.keyUsage)
        val usage = actual.copyOf(NATIVE_ADDITIONAL_USAGE_SIZE)
        usage[NATIVE_ADDITIONAL_USAGE_INDEX] = true
        checkUsage(candidate, usage)
    }
}

private fun checkUsage(candidate: CertificateCandidate, nativeUsage: BooleanArray?) {
    val extensions = candidate.extensions
    checkPolicy(
        candidate,
        extensions.copy(purpose = extensions.purpose.copy(keyUsage = nativeUsage)),
        TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
    )
}

private fun checkPolicy(
    candidate: CertificateCandidate,
    native: NativeCertificateExtensions,
    expected: TimestampResponseRejection,
) {
    rejects(expected) { TsaCertificatePolicy.check(candidate.copy(extensions = native), null) }
}

private fun EvidenceObservations.verifyExtensionLayouts() {
    val extension = element("300606022a030400")
    val wrapper = Asn1.ExplicitlyTagged(3uL) { +Asn1Sequence(listOf(extension)) }
    observed("P11-unknown-noncritical-extension") {
        val native = ResponseCertificateExtensions.read(listOf(wrapper), operation())
        check(native.oids == setOf("1.2.3") && native.critical.isEmpty())
    }
    observed("P12-repeated-extension-wrapper") {
        rejects(TimestampResponseRejection.INVALID_RESPONSE) {
            ResponseCertificateExtensions.read(listOf(wrapper, wrapper), operation())
        }
    }
    observed("P13-empty-extension-sequence") {
        rejects(TimestampResponseRejection.INVALID_RESPONSE) {
            ResponseCertificateExtensions.read(listOf(element("a3023000")), operation())
        }
    }
    observed("P14-extension-field-count") {
        val short = Asn1.ExplicitlyTagged(3uL) { +Asn1Sequence(listOf(element("3000"))) }
        rejects(TimestampResponseRejection.INVALID_RESPONSE) {
            ResponseCertificateExtensions.read(listOf(short), operation())
        }
    }
}

private fun operation(): ResponseOperation {
    val algorithm = TimestampDigestAlgorithm.SHA_256
    return ResponseOperation(
        limits = TimestampResponseLimits(),
        checkpoint = {},
        certificates = emptyList(),
        expected =
            ExpectedTimestampRequest(
                algorithm = algorithm,
                digest = ByteArray(algorithm.digestLength),
                policy = null,
                nonce = null,
                isCertificateRequested = false,
            ),
        policies = emptyList(),
    )
}

internal fun rejects(expected: TimestampResponseRejection, exercise: () -> Unit) {
    val failure = runCatching(exercise).exceptionOrNull()
    check(failure is TimestampResponseException && failure.reason == expected) {
        "Expected $expected, observed ${failure?.message.orEmpty()}."
    }
}

internal fun element(wire: String): Asn1Element = Asn1Element.parse(wire.hexToByteArray())
