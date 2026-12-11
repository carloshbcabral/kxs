package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.reference.XmlParsedReference
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Resolves every independent descriptor once, before any private-key operation. */
internal class SameDocumentTargetSelection(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val inputs: SignatureVerificationInputs,
) {
    fun resolve(targets: List<XmlSameDocumentReferenceTarget>): List<SameDocumentReferenceInput> {
        val uris = HashSet<String>()
        val result = ArrayList<SameDocumentReferenceInput>(targets.size)
        for (target in targets) {
            work.selectionVisit()
            inputs.location(target.location)
            val parsed = XmlReferenceSelection.describe(true, target.referenceUri, work)
            if (
                parsed.form != XmlReferenceForm.SHORTHAND ||
                    target.referenceUri != "#" + parsed.targetId
            ) {
                rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
            }
            if (!uris.add(target.referenceUri)) {
                rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
            }
            val key =
                snapshot.findId(checkNotNull(parsed.targetId))
                    ?: rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
            val expected = SignatureLocationLookup(snapshot, work).find(target.location)
            if (key != expected) rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
            requireAdmittedTarget(key, result)
            result.add(SameDocumentReferenceInput(target.referenceUri, key, parsed))
        }
        return result
    }

    private fun requireAdmittedTarget(
        key: XmlNodeKey,
        previous: List<SameDocumentReferenceInput>,
    ) {
        if (key == snapshot.rootKey) {
            rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        }
        val element = snapshot.element(key)
        if (
            element.name.namespaceUri == SignatureAlgorithms.NAMESPACE &&
                element.name.localName == "Manifest"
        ) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
        val end = snapshot.record(key).subtreeEndExclusive
        for (other in previous) {
            work.selectionVisit()
            val otherEnd = snapshot.record(other.key).subtreeEndExclusive
            if (
                key.ordinal in other.key.ordinal until otherEnd ||
                    other.key.ordinal in key.ordinal until end
            ) {
                rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
            }
        }
    }
}

/** Original snapshot identity and single lexical parse; never a caller-supplied node handle. */
internal data class SameDocumentReferenceInput(
    val uri: String,
    val key: XmlNodeKey,
    val parsed: XmlParsedReference,
)
