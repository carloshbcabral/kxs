package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlMembershipWork
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Dispatcher-confined work and cache for one operation; never stored in an immutable snapshot. */
internal class XmlSelectionWork(
    override val limits: XmlReferenceLimits,
    override val checkpoint: () -> Unit,
    override val frame: XmlWorkFrame?,
) : XmlSnapshotWork, XmlMembershipWork {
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

    override fun completedMembershipCheck() {
        if (completedMembershipChecks >= limits.maxSelectionVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        completedMembershipChecks++
        checkpoint()
    }

    override fun acceptedIdClaim() {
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

    override fun wireCheckpoint() {
        try {
            checkpoint()
        } catch (failure: XmlReferenceException) {
            val reason =
                if (failure.reason == XmlReferenceRejection.REFERENCE_LIMIT) {
                    XmlRejection.INPUT_LIMIT
                } else {
                    XmlRejection.INVALID_CHARACTER
                }
            throw XmlProcessingException(reason)
        }
    }

    override fun namespaceVisits(count: Int) {
        checkpoint()
        require(count >= 0) { "Namespace work must be non-negative." }
        if (count > limits.maxNamespaceVisits - namespaceVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        namespaceVisits += count
    }

    override fun selectionVisit() {
        selectionVisits(1)
    }

    override fun selectionVisits(count: Int) {
        checkpoint()
        require(count >= 0) { "Selection work must be non-negative." }
        if (count > limits.maxSelectionVisits - selectionVisits) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        selectionVisits += count
    }

    override fun context(key: XmlNodeKey): Map<String, String>? = contexts[key]

    override fun retainContext(key: XmlNodeKey, value: Map<String, String>) {
        selectionVisit()
        contexts[key] = value
    }
}
