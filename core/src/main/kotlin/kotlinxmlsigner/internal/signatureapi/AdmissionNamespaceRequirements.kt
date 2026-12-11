package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlNames
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNamespaceBindings
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Requires exact source/output/expected agreement; visible use and PrefixList are both valid. */
internal class AdmissionNamespaceRequirements(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val witness: AdmissionReceiptWitness,
    private val payloadKey: XmlNodeKey,
    private val limits: XmlSignatureReceiptLimits,
) {
    fun check(requirement: XmlPayloadRequirement): Unit {
        work.selectionVisit()
        if (requirement.requiredNamespaceBindings.size > limits.maxRequiredNamespaceBindings) {
            throw CanonicalProjectionException(CanonicalProjectionRejection.EVENT_LIMIT)
        }
        val lookup = SignatureLocationLookup(snapshot, work)
        val end = snapshot.record(payloadKey).subtreeEndExclusive
        for (binding in requirement.requiredNamespaceBindings) {
            work.selectionVisit()
            validate(binding)
            val at =
                lookup.find(binding.at)
                    ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.LOCATION_MISMATCH)
            if (at.ordinal < payloadKey.ordinal || at.ordinal >= end) {
                rejectPayloadCoverage(XmlPayloadCoverageRejection.LOCATION_MISMATCH)
            }
            val projected =
                witness.receipt.element(at)
                    ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED)
            val source = snapshot.namespaceContext(at, work)[binding.prefix]
            val output = projected.namespaces[binding.prefix]
            if (source != binding.expectedNamespaceUri || output != binding.expectedNamespaceUri) {
                rejectPayloadCoverage(XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED)
            }
        }
    }

    private fun validate(binding: XmlRequiredNamespaceBinding): Unit {
        work.selectionVisits(binding.prefix.length)
        work.selectionVisits(binding.expectedNamespaceUri.length)
        try {
            if (binding.prefix.isNotEmpty()) {
                XmlNames.requireNcName(binding.prefix, work::selectionVisit)
            }
            // Reuse the existing namespace syntax/reserved-binding validator; no URI is resolved.
            val checked =
                XmlNamespaceBindings.context(
                    declarations =
                        listOf(
                            XmlNamespace(
                                prefix = binding.prefix,
                                uri = binding.expectedNamespaceUri,
                            ),
                        ),
                    parent = emptyMap(),
                    checkpoint = work::selectionVisit,
                )
            if (checked[binding.prefix] != binding.expectedNamespaceUri) invalidAdmissionTrace()
        } catch (_: XmlProcessingException) {
            rejectPayloadCoverage(XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED)
        }
    }
}
