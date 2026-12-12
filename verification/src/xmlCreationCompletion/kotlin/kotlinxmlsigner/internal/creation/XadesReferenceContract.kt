package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.xades.ProfileSemanticBinding
import kotlinxmlsigner.internal.xades.ProfileSemanticParts
import kotlinxmlsigner.internal.xades.XadesUnsignedScope

private val rejected = XmlXadesProfileStatus.REJECTED
private val unsupported = XmlXadesProfileStatus.UNSUPPORTED

internal fun ProfileSemanticBinding.checkReferenceBinding(
    result: SignatureEngineResult,
    profile: XmlXadesProfile,
    parts: ProfileSemanticParts,
    snapshot: XmlSnapshot,
    work: XmlSelectionWork,
) {
    check(parts.dataReference === result.references[0])
    check(parts.propertiesReference === result.references[1] && parts.unsigned == null)
    check(parts.propertiesIndex == 1)
    val witness = parts.payloadReference()
    check(witness.index == 0 && witness.target == parts.dataReference.selection?.targetKey)
    val reversed = result.copy(references = result.references.reversed())
    val swapped = locate(reversed, profile, XadesUnsignedScope.BASE_ONLY)
    check(swapped.propertiesIndex == 0 && swapped.propertiesReference === parts.propertiesReference)
    check(swapped.dataReference === parts.dataReference)
    check(swapped.payloadReference() == witness.copy(index = 1))
    fun mismatch(selection: XmlNodeSelection?, reason: String) {
        val check = parts.propertiesReference.copy(selection = selection)
        val altered = result.copy(references = listOf(parts.dataReference, check))
        requireFailure(rejected, reason) {
            locate(altered, profile, XadesUnsignedScope.BASE_ONLY)
        }
    }
    mismatch(null, "PROPERTIES_SELECTION_MISSING")
    mismatch(parts.dataReference.selection, "PROPERTIES_SELECTION_OWNER_OR_TARGET")
    // A second view retains the exact keys but cannot supply the selection.
    val other = snapshot.unmetered
    check(other !== snapshot)
    val foreignData =
        XmlNodeSelection.Builder(other, work).includeSubtree(witness.target).build(witness.target)
    val changedOwner = parts.dataReference.copy(selection = foreignData)
    requireFailure(rejected, "DATA_SELECTION_OWNER") {
        locate(
            result.copy(references = listOf(changedOwner, parts.propertiesReference)),
            profile,
            XadesUnsignedScope.BASE_ONLY,
        )
    }
    val foreign =
        XmlNodeSelection.Builder(other, work)
            .includeSubtree(parts.properties)
            .build(parts.properties)
    check(foreign.targetKey == parts.properties)
    mismatch(foreign, "PROPERTIES_SELECTION_OWNER_OR_TARGET")
    val partial =
        XmlNodeSelection.Builder(snapshot, work)
            .includeElementShell(parts.properties)
            .build(parts.properties)
    mismatch(partial, "PROPERTIES_SUBSET_SELECTION")
    result.checkReferenceCount(this, profile, partial)
}

private fun SignatureEngineResult.checkReferenceCount(
    binding: ProfileSemanticBinding,
    profile: XmlXadesProfile,
    partial: XmlNodeSelection,
) {
    val (data, properties) = references
    fun extraData(selection: XmlNodeSelection?, status: XmlXadesProfileStatus, code: String) {
        val checks = listOf(data, properties.copy(selection = selection), data)
        requireFailure(status, code) {
            binding.locate(copy(references = checks), profile, XadesUnsignedScope.BASE_ONLY)
        }
    }
    // Validate the entire properties selection before counting ordinary data references.
    extraData(partial, rejected, "PROPERTIES_SUBSET_SELECTION")
    extraData(properties.selection, unsupported, "ONE_ORDINARY_DATA_REFERENCE_ONLY")
    for (checks in listOf(listOf(data, data), listOf(properties, properties))) {
        requireFailure(rejected, "SIGNED_PROPERTIES_REFERENCE_CARDINALITY") {
            binding.locate(copy(references = checks), profile, XadesUnsignedScope.BASE_ONLY)
        }
    }
}
