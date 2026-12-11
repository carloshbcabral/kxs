package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Dispatcher-confined work and cache for one operation; never stored in an immutable snapshot. */
internal class XmlSelectionWork(
    val limits: XmlReferenceLimits,
    val checkpoint: () -> Unit,
    val frame: XmlWorkFrame?,
) {
    private var namespaceVisits: Int = 0
    private var selectionVisits: Int = 0
    private val contexts: MutableMap<XmlNodeKey, Map<String, String>> = HashMap()
    var processedIdClaims: Int = 0
        private set

    var decodedPercentTriplets: Int = 0
        private set

    var completedMembershipChecks: Int = 0
        private set

    constructor(limits: XmlReferenceLimits, checkpoint: () -> Unit) : this(limits, checkpoint, null)

    fun completedMembershipCheck() {
        if (completedMembershipChecks >= limits.maxSelectionVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        completedMembershipChecks++
        checkpoint()
    }

    fun acceptedIdClaim() {
        if (processedIdClaims >= limits.maxIdClaims) rejectReference(XmlReferenceRejection.ID_LIMIT)
        processedIdClaims++
        selectionVisit()
    }

    fun decodedTriplet() {
        if (decodedPercentTriplets >= limits.maxSelectionVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        decodedPercentTriplets++
        selectionVisit()
    }

    fun namespaceVisits(count: Int = 1) {
        checkpoint()
        require(count >= 0) { "Namespace work must be non-negative." }
        if (count > limits.maxNamespaceVisits - namespaceVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        namespaceVisits += count
    }

    fun selectionVisit() {
        selectionVisits(1)
    }

    fun selectionVisits(count: Int) {
        checkpoint()
        require(count >= 0) { "Selection work must be non-negative." }
        if (count > limits.maxSelectionVisits - selectionVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        selectionVisits += count
    }

    fun context(key: XmlNodeKey): Map<String, String>? = contexts[key]

    fun retainContext(key: XmlNodeKey, value: Map<String, String>) {
        selectionVisit()
        contexts[key] = value
    }
}
