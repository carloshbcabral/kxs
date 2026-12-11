package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlOwningSignatureExclusion
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Authorizes only a real enveloped transform's exact selected Signature subtree. */
internal class AdmissionOwnedSignature(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
) {
    fun excludedOwner(
        result: SignatureEngineResult,
        witness: AdmissionReceiptWitness,
        payloadKey: XmlNodeKey,
        policy: XmlOwningSignatureExclusion,
    ): XmlNodeKey? {
        work.selectionVisit()
        val owner = result.shape.signature
        snapshot.element(owner)
        var hasOwnedTransform = false
        for (transform in witness.reference.transforms) {
            work.selectionVisit()
            if (transform.algorithm == SignatureAlgorithms.ENVELOPED) {
                val transforms = parent(transform.element)
                requireName(transforms, "Transforms")
                val reference = parent(transforms)
                val signedInfo = parent(reference)
                val signature = parent(signedInfo)
                if (
                    reference != witness.reference.element ||
                        signedInfo != result.shape.signedInfo ||
                        signature != owner
                ) {
                    invalidContext()
                }
                requireName(reference, "Reference")
                requireName(signedInfo, "SignedInfo")
                requireName(signature, "Signature")
                requireName(transform.element, "Transform")
                requireAlgorithm(transform.element)
                hasOwnedTransform = true
            }
        }
        val end = snapshot.record(payloadKey).subtreeEndExclusive
        if (!hasOwnedTransform || owner.ordinal <= payloadKey.ordinal || owner.ordinal >= end) {
            return null
        }
        if (
            policy != XmlOwningSignatureExclusion.ALLOW_EXACT_TRANSFORM_OWNER ||
                witness.selection.contains(owner, work) ||
                witness.receipt.hasNode(owner)
        ) {
            rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED)
        }
        return owner
    }

    private fun parent(key: XmlNodeKey): XmlNodeKey {
        work.selectionVisit()
        return snapshot.record(key).parent ?: invalidContext()
    }

    private fun requireName(key: XmlNodeKey, local: String): Unit {
        work.selectionVisit()
        val name = snapshot.element(key).name
        if (name.namespaceUri != SignatureAlgorithms.NAMESPACE || name.localName != local) {
            invalidContext()
        }
    }

    private fun invalidContext(): Nothing =
        throw XmlReferenceException(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)

    private fun requireAlgorithm(key: XmlNodeKey): Unit {
        var isMatching = false
        for (attribute in snapshot.element(key).attributes) {
            work.selectionVisit()
            if (attribute.name.namespaceUri.isEmpty() && attribute.name.localName == "Algorithm") {
                isMatching = attribute.value == SignatureAlgorithms.ENVELOPED
            }
        }
        if (!isMatching) invalidContext()
    }
}
