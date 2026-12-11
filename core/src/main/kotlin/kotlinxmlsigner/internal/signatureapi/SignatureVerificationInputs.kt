package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.c14n.rejectProjection
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xml.XmlIdRegistration

/** Rechecks independent DTO construction caps against this operation before copying/using them. */
internal class SignatureVerificationInputs(
    private val options: SignatureVerificationOptions,
    private val work: XmlSelectionWork,
) {
    fun check(
        requirement: XmlPayloadRequirement,
        selection: XmlSignatureSelection,
        receiptLimits: XmlSignatureReceiptLimits = options.receipt,
    ): Unit {
        location(requirement.location)
        if (selection is XmlSignatureSelection.At) location(selection.location)
        if (
            requirement.requiredNamespaceBindings.size > receiptLimits.maxRequiredNamespaceBindings
        ) {
            rejectProjection(CanonicalProjectionRejection.EVENT_LIMIT)
        }
        for (binding in requirement.requiredNamespaceBindings) {
            work.selectionVisit()
            location(binding.at)
            text(binding.prefix)
            text(binding.expectedNamespaceUri)
        }
    }

    fun idPolicy(policy: XmlSignatureIdPolicy): XmlIdPolicy {
        if (policy.registrations.size > options.reference.maxRegistryEntries) {
            rejectReference(XmlReferenceRejection.ID_LIMIT)
        }
        val registrations =
            policy.registrations.map { name ->
                work.selectionVisit()
                XmlIdRegistration(namespaceUri = name.namespaceUri, localName = name.localName)
            }
        return XmlIdPolicy(
            registrations = registrations,
            isXmlIdProcessing = policy.isXmlIdProcessing,
            limits = options.reference,
            checkpoint = work::selectionVisit,
        )
    }

    fun location(value: XmlElementLocation): Unit {
        if (value.elementPath.size >= options.xml.maxDepth) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        work.selectionVisits(value.elementPath.size)
        name(value.expectedName)
        value.expectedParentName?.let { name(it) }
    }

    private fun name(value: XmlExpandedName): Unit {
        text(value.namespaceUri)
        text(value.localName)
    }

    private fun text(value: String): Unit {
        XmlReferenceText.measure(
            text = value,
            maximum = options.xml.maxInputBytes,
            limitReason = XmlReferenceRejection.SELECTION_LIMIT,
            invalidReason = XmlReferenceRejection.LOCATION_MISMATCH,
            checkpoint = work::selectionVisit,
        )
    }
}
