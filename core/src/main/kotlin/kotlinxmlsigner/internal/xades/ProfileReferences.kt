package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.internal.signature.ReferenceDigestMethod
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureTransform
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class XadesDataReference(val index: Int, val target: XmlNodeKey)

internal fun requireProfileAlgorithms(result: SignatureEngineResult) {
    val method = result.shape.method
    if (method != SignatureMethod.RSA_SHA256 && method != SignatureMethod.ECDSA_SHA256) {
        semanticUnsupported("SIGNATURE_ALGORITHM")
    }
    if (result.shape.references.any { it.digestMethod != ReferenceDigestMethod.SHA256 }) {
        semanticUnsupported("REFERENCE_DIGEST_ALGORITHM")
    }
    if (result.shape.canonicalization.isIncludingComments) {
        semanticUnsupported("SIGNED_INFO_CANONICALIZATION")
    }
}

internal fun propertiesReferenceIndex(references: List<SignatureReferenceCheck>): Int {
    var found = -1
    for ((index, check) in references.withIndex()) {
        if (check.reference.type == PROPERTIES_TYPE) {
            if (found >= 0) semanticReject("SIGNED_PROPERTIES_REFERENCE_CARDINALITY")
            found = index
        }
    }
    if (found < 0) semanticReject("SIGNED_PROPERTIES_REFERENCE_CARDINALITY")
    return found
}

/** Keep the original checks and their positions together after binding the properties. */
internal class ProfileSemanticParts(
    val properties: XmlNodeKey,
    val unsigned: XmlNodeKey?,
    val propertiesIndex: Int,
    result: SignatureEngineResult,
    tree: ProfileSemanticTree,
) {
    val propertiesReference: SignatureReferenceCheck = result.references[propertiesIndex]
    val dataReference: SignatureReferenceCheck
    private val witness: XadesDataReference

    init {
        if (result.references.size != 2) semanticUnsupported("ONE_ORDINARY_DATA_REFERENCE_ONLY")
        val dataIndex = 1 - propertiesIndex
        dataReference = result.references[dataIndex]
        val selection = dataReference.selection ?: semanticReject("DATA_SELECTION_MISSING")
        val snapshot = tree.core.snapshot
        if (selection.snapshot !== snapshot) semanticReject("DATA_SELECTION_OWNER")
        val target = selection.targetKey ?: semanticReject("DATA_SELECTION_MISSING")
        if (
            snapshot.containsInSubtree(
                root = result.shape.signature,
                atom = target,
                work = tree.core.work,
            )
        ) {
            semanticUnsupported("COUNTERSIGNATURE_OR_INTERNAL_DATA")
        }
        witness =
            XadesDataReference(
                index = dataIndex,
                target = if (target == snapshot.documentKey) snapshot.rootKey else target,
            )
    }

    /** Called after recording the properties index so a data transform failure retains it. */
    fun payloadReference(): XadesDataReference {
        if (!isPlainCanonicalization(dataReference.reference.transforms, allowEnveloped = true)) {
            semanticUnsupported("DATA_REFERENCE_TRANSFORMS")
        }
        return witness
    }
}

/** Only the data reference may first remove the signature that owns the transform. */
internal fun isPlainCanonicalization(
    transforms: List<SignatureTransform>,
    allowEnveloped: Boolean = false,
): Boolean {
    val start =
        if (
            allowEnveloped && transforms.firstOrNull()?.algorithm == SignatureAlgorithms.ENVELOPED
        ) {
            1
        } else {
            0
        }
    return when (transforms.size - start) {
        0 -> true
        1 -> transforms[start].canonicalization?.isIncludingComments == false
        else -> false
    }
}
