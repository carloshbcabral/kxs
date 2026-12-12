package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlText

private const val SIGNED_PROPERTIES_ELEMENT = "SignedProperties"
private const val DIRECT_QUALIFYING_PROPERTIES = "DIRECT_QUALIFYING_PROPERTIES"

internal enum class XadesUnsignedScope {
    BASE_ONLY,
    DIRECT_TIMESTAMP,
    ORDERED_TIMESTAMPS,
    BASELINE_EVIDENCE_VALUES,
    CLASSIC_VALIDATION_REFERENCES,
    CLASSIC_REFERENCE_TIMESTAMPS,
    CLASSIC_LONG_TERM_VALUES,
    CLASSIC_ARCHIVE,
    BASELINE_ARCHIVE,
}

internal class ProfileSemanticBinding(private val tree: ProfileSemanticTree) {
    fun locate(
        result: SignatureEngineResult,
        profile: XmlXadesProfile,
        unsignedScope: XadesUnsignedScope,
    ): ProfileSemanticParts {
        requireProfileAlgorithms(result)
        val qualifying = requireQualifying(result, profile, unsignedScope)
        val children =
            tree.sequence(qualifying, listOf(SIGNED_PROPERTIES_ELEMENT, "UnsignedProperties"))
        if (
            profile == XmlXadesProfile.CLASSIC_BES &&
                children.none { tree.named(it, SIGNED_PROPERTIES_ELEMENT) } &&
                hasSignedKeyInfo(result)
        ) {
            semanticUnsupported("CLASSIC_SIGNED_KEYINFO_ROUTE_NOT_PROCESSED")
        }
        val unsigned = children.singleOrNull { tree.named(it, "UnsignedProperties") }
        if (unsigned != null && unsignedScope == XadesUnsignedScope.BASE_ONLY) {
            semanticUnsupported("UNSIGNED_PROPERTIES_NOT_ASSESSED")
        }
        val properties = tree.one(qualifying, SIGNED_PROPERTIES_ELEMENT)
        val propertyId =
            tree.attributes(properties, setOf("Id"))["Id"]
                ?: semanticReject("SIGNED_PROPERTIES_ID_MISSING")
        val propertiesIndex = propertiesReferenceIndex(result.references)
        val reference = result.references[propertiesIndex]
        if (reference.reference.uri != "#$propertyId") {
            semanticReject("SIGNED_PROPERTIES_REFERENCE_URI")
        }
        requireWholeProperties(reference, properties)
        return ProfileSemanticParts(
            properties = properties,
            unsigned = unsigned,
            propertiesIndex = propertiesIndex,
            result = result,
            tree = tree,
        )
    }

    private fun requireQualifying(
        result: SignatureEngineResult,
        profile: XmlXadesProfile,
        unsignedScope: XadesUnsignedScope,
    ): XmlNodeKey {
        val signature = result.shape.signature
        val objects =
            tree.children(signature).filter {
                tree.named(key = it, local = "Object", namespace = SignatureAlgorithms.NAMESPACE)
            }
        if (objects.isEmpty()) {
            if (profile == XmlXadesProfile.CLASSIC_BES && hasSignedKeyInfo(result)) {
                semanticUnsupported("CLASSIC_SIGNED_KEYINFO_ROUTE_NOT_PROCESSED")
            }
            semanticReject(DIRECT_QUALIFYING_PROPERTIES)
        }
        val qualifyingObject =
            if (
                unsignedScope == XadesUnsignedScope.CLASSIC_ARCHIVE ||
                    unsignedScope == XadesUnsignedScope.BASELINE_ARCHIVE
            ) {
                objects.singleOrNull { hasQualifyingProperty(tree, it) }
                    ?: semanticReject(DIRECT_QUALIFYING_PROPERTIES)
            } else {
                objects.singleOrNull() ?: semanticUnsupported("DIRECT_SINGLE_OBJECT_ONLY")
            }
        tree.attributes(qualifyingObject, setOf("Id", "MimeType", "Encoding"))
        val objectChildren = tree.children(qualifyingObject)
        if (
            objectChildren.size != 1 || !tree.named(objectChildren.single(), "QualifyingProperties")
        ) {
            semanticReject(DIRECT_QUALIFYING_PROPERTIES)
        }
        val qualifying = objectChildren.single()
        val signatureId =
            tree.attributes(signature, setOf("Id"))["Id"] ?: semanticReject("SELECTED_SIGNATURE_ID")
        if (tree.attributes(qualifying, setOf("Target", "Id"))["Target"] != "#$signatureId") {
            semanticReject("TARGET_OWNER_MISMATCH")
        }
        return qualifying
    }

    private fun hasSignedKeyInfo(result: SignatureEngineResult): Boolean {
        val keyInfo =
            tree.children(result.shape.signature).singleOrNull {
                tree.named(it, local = "KeyInfo", namespace = SignatureAlgorithms.NAMESPACE)
            } ?: return false
        return result.references.any {
            it.selection?.targetKey == keyInfo && isPlainCanonicalization(it.reference.transforms)
        }
    }

    private fun requireWholeProperties(reference: SignatureReferenceCheck, expected: XmlNodeKey) {
        val selection = reference.selection ?: semanticReject("PROPERTIES_SELECTION_MISSING")
        if (selection.snapshot !== tree.core.snapshot || selection.targetKey != expected) {
            semanticReject("PROPERTIES_SELECTION_OWNER_OR_TARGET")
        }
        if (!isPlainCanonicalization(reference.reference.transforms)) {
            semanticUnsupported("SIGNED_PROPERTIES_TRANSFORMS")
        }
        var ordinal = expected.ordinal
        val end = tree.core.snapshot.record(expected).subtreeEndExclusive
        while (ordinal < end) {
            val key = tree.core.snapshot.recordAtOrdinal(ordinal).key
            val node = tree.core.snapshot.record(key).node
            if (
                (node is XmlElement || node is XmlText) && !selection.contains(key, tree.core.work)
            ) {
                semanticReject("PROPERTIES_SUBSET_SELECTION")
            }
            ordinal++
        }
    }
}

internal fun hasQualifyingProperty(tree: ProfileSemanticTree, owner: XmlNodeKey): Boolean {
    var hasQualifying = false
    tree.core.visitChildren(owner) { child ->
        val node = tree.core.snapshot.record(child).node
        if (node is XmlElement && node.name.namespaceUri == PROFILE_NS) {
            if (node.name.localName == "QualifyingPropertiesReference") {
                semanticUnsupported("DISTRIBUTED_QUALIFYING_PROPERTIES_REFERENCE")
            }
            if (node.name.localName == "QualifyingProperties") hasQualifying = true
        }
    }
    return hasQualifying
}
