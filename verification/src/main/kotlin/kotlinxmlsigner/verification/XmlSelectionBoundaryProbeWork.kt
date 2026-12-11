package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork

internal object XmlSelectionBoundaryProbeWork {
    fun configuration(vector: XmlSelectionBoundaryVector) {
        val defaults = XmlReferenceLimits()
        val value = vector.numbers.first()
        val limits =
            when (vector.variant) {
                "maxUriUtf8Bytes" -> defaults.copy(maxUriUtf8Bytes = value)
                "maxIdValueUtf8Bytes" -> defaults.copy(maxIdValueUtf8Bytes = value)
                "maxIdClaims" -> defaults.copy(maxIdClaims = value)
                "maxSelectionAtoms" -> defaults.copy(maxSelectionAtoms = value)
                "maxSelectionVisits" -> defaults.copy(maxSelectionVisits = value)
                "maxNamespaceVisits" -> defaults.copy(maxNamespaceVisits = value)
                "maxRegistryEntries" -> defaults.copy(maxRegistryEntries = value)
                "ALL_ZERO" ->
                    XmlReferenceLimits(
                        maxUriUtf8Bytes = value,
                        maxIdValueUtf8Bytes = value,
                        maxIdClaims = value,
                        maxSelectionAtoms = value,
                        maxSelectionVisits = value,
                        maxNamespaceVisits = value,
                        maxRegistryEntries = value,
                    )
                else -> error("The boundary configuration variant is unknown.")
            }
        check(vector.variant == "ALL_ZERO") {
            "A negative configuration was unexpectedly accepted."
        }
        check(
            listOf(
                    limits.maxUriUtf8Bytes,
                    limits.maxIdValueUtf8Bytes,
                    limits.maxIdClaims,
                    limits.maxSelectionAtoms,
                    limits.maxSelectionVisits,
                    limits.maxNamespaceVisits,
                    limits.maxRegistryEntries,
                )
                .all { it == 0 },
        )
    }

    fun execute(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val maximum = vector.numbers.first()
        val limits =
            when (vector.variant) {
                "NAMESPACE_COUNTS" -> XmlReferenceLimits(maxNamespaceVisits = maximum)
                "CLAIMS" -> XmlReferenceLimits(maxIdClaims = maximum)
                else -> XmlReferenceLimits(maxSelectionVisits = maximum)
            }
        var observedCheckpoints = 0
        val work =
            XmlSelectionWork(limits) {
                checkpoint()
                observedCheckpoints++
            }
        when (vector.variant) {
            "SELECTION_COUNTS" -> {
                for (count in vector.numbers.drop(1)) work.selectionVisits(count)
            }
            "NAMESPACE_COUNTS" -> {
                for (count in vector.numbers.drop(1)) work.namespaceVisits(count)
            }
            "MEMBERSHIP" -> {
                check(vector.numbers[1] == 2)
                work.completedMembershipCheck()
                check(work.completedMembershipChecks == 1)
                work.completedMembershipCheck()
            }
            "DECODED" -> {
                check(vector.numbers[1] == 2)
                work.decodedTriplet()
                check(work.decodedPercentTriplets == 1)
                work.decodedTriplet()
            }
            "CLAIMS" -> {
                check(vector.numbers[1] == 2)
                work.acceptedIdClaim()
                check(work.processedIdClaims == 1)
                work.acceptedIdClaim()
            }
            else -> {
                error("The boundary work operation is unknown.")
            }
        }
        check(observedCheckpoints == vector.numbers.size - 1) {
            "A completed work operation did not reach its real checkpoint."
        }
    }
}
