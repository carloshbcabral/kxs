package kotlinxmlsigner.verification.odf

import java.io.File
import java.security.cert.CertificateFactory
import kotlinxmlsigner.internal.odf.OdfPackageReader
import kotlinxmlsigner.internal.odf.OdfPackageSignatureResult
import kotlinxmlsigner.internal.odf.OdfPackageSignatureVerifier
import kotlinxmlsigner.internal.signature.SignatureOperationLimits

private const val EXACT_REFERENCE_COUNT = 4
private const val EXACT_LARGEST_REFERENCE = 442
private const val SMALL_SIGNED_INFO_BUDGET = 5

internal object OdfSignatureBudgetCoverage {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 2)
        val (exact, certificate) = args.map(::File)
        val key =
            certificate.inputStream().use { input ->
                CertificateFactory.getInstance("X.509").generateCertificate(input).publicKey
            }
        val snapshot = OdfPackageReader.read(exact)
        for ((name, limits, isAccepted) in cases) {
            val outcome = OdfPackageSignatureVerifier(limits).verify(snapshot, key)
            if (isAccepted) {
                check(outcome is OdfPackageSignatureResult.Authenticated)
                check(outcome.covered.size == EXACT_REFERENCE_COUNT)
            } else {
                check(outcome == OdfPackageSignatureResult.Rejected.MEMBER_INPUT_LIMIT)
            }
            System.out.println("PASS $name")
        }
    }
}

private data class BudgetCase(
    val name: String,
    val limits: SignatureOperationLimits,
    val isAccepted: Boolean,
)

private val cases =
    listOf(
        BudgetCase(
            "exact reference count",
            SignatureOperationLimits(maxReferences = EXACT_REFERENCE_COUNT),
            isAccepted = true,
        ),
        BudgetCase(
            "one fewer reference",
            SignatureOperationLimits(maxReferences = EXACT_REFERENCE_COUNT - 1),
            isAccepted = false,
        ),
        BudgetCase(
            "exact maximum reference octets",
            SignatureOperationLimits(maxReferenceBytes = EXACT_LARGEST_REFERENCE),
            isAccepted = true,
        ),
        BudgetCase(
            "one fewer reference octet",
            SignatureOperationLimits(maxReferenceBytes = EXACT_LARGEST_REFERENCE - 1),
            isAccepted = false,
        ),
        BudgetCase(
            "configured SignedInfo octets",
            SignatureOperationLimits(maxSignedInfoBytes = SMALL_SIGNED_INFO_BUDGET),
            isAccepted = false,
        ),
    )
