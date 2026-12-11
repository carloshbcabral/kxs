package qualification.evidence

import kotlinxmlsigner.verification.certificate.loadPairedPathCorpora
import kotlinxmlsigner.verification.certificate.orderedReport
import qualification.certlayout.verifyCertificateLayout
import qualification.crlusage.verifyDirectCrlIssuerUsage
import qualification.keypolicy.verifyKeyPolicy
import qualification.ocsp.verifyOcspTimeline
import qualification.tsapolicy.verifyTimestampPolicy
import qualification.tsapolicy.verifyTimestampPrecision
import qualification.validity.verifyValidity

private const val PUBLIC_KEY_FIXTURES = 2
private const val INTERNAL_CASES = 130

internal object RunInternalEvidenceCorpus {
    @JvmStatic
    fun main(arguments: Array<String>) {
        val (keys, base) = loadPairedPathCorpora(arguments, PUBLIC_KEY_FIXTURES)
        val leaf = base.getValue("N_TSA.der")
        val observations = EvidenceObservations()
        observations.verifyValidity(leaf)
        observations.verifyKeyPolicy(
            der = leaf,
            firstEc = keys.getValue("EC_256_01.der"),
            secondEc = keys.getValue("EC_256_02.der"),
        )
        observations.verifyCertificateLayout(leaf)
        observations.verifyTimestampPolicy(leaf)
        verifyDirectCrlIssuerUsage(observations::observed)
        verifyOcspTimeline(observations::observed)
        observations.verifyTimestampPrecision()
        System.out.println(orderedReport(observations.snapshot(), INTERNAL_CASES))
    }
}

internal class EvidenceObservations {
    private val rows = mutableListOf<String>()

    fun observed(id: String, exercise: () -> Unit) {
        exercise()
        rows.add("$id\tPASS")
    }

    fun snapshot(): List<String> = rows.toList()
}
