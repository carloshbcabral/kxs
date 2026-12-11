package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionReceipt
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** One exact validated Reference/selection/receipt; no root fallback or receipt union. */
internal data class AdmissionReceiptWitness(
    val reference: SignatureReference,
    val selection: XmlNodeSelection,
    val canonicalization: SignatureCanonicalization,
    val receipt: CanonicalProjectionReceipt,
    val root: CanonicalProjectedElement,
)

internal fun admissionWitness(
    snapshot: XmlSnapshot,
    result: SignatureEngineResult,
    referenceIndex: Int,
    payloadKey: XmlNodeKey,
    work: XmlSelectionWork,
): AdmissionReceiptWitness {
    work.selectionVisit()
    snapshot.element(payloadKey)
    snapshot.element(result.shape.signature)
    if (result.references.size != result.shape.references.size) invalidAdmissionTrace()
    for (index in result.references.indices) {
        work.selectionVisit()
        if (result.references[index].reference !== result.shape.references[index]) {
            invalidAdmissionTrace()
        }
    }
    val manifest = result.manifest
    if (manifest != null && referenceIndex in manifest.directIndexes) {
        rejectPayloadCoverage(XmlPayloadCoverageRejection.REFERENCE_WITNESS_MISSING)
    }
    val check =
        result.references.getOrNull(referenceIndex)
            ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.REFERENCE_WITNESS_MISSING)
    val selection =
        check.selection ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN)
    if (selection.snapshot !== snapshot) {
        throw XmlReferenceException(XmlReferenceRejection.FOREIGN_SNAPSHOT)
    }
    val method =
        check.canonicalization
            ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN)
    val receipt =
        check.projection ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN)
    val root =
        receipt.element(payloadKey)
            ?: rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED)
    if (receipt.root !== root || root.observedSource != payloadKey) invalidAdmissionTrace()
    return AdmissionReceiptWitness(
        reference = check.reference,
        selection = selection,
        canonicalization = method,
        receipt = receipt,
        root = root,
    )
}

internal fun invalidAdmissionTrace(): Nothing =
    throw CanonicalProjectionException(CanonicalProjectionRejection.INVALID_TRACE)
