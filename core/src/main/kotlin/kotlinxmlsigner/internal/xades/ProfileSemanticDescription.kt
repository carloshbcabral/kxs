package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val DESCRIPTION_MAXIMUM_UTF16_UNITS = 1024
private const val SCHEMA_INSTANCE_NAMESPACE = "http://www.w3.org/2001/XMLSchema-instance"
private val schemaInstanceHints = setOf("type", "schemaLocation", "noNamespaceSchemaLocation")

/** Checks only simple description text from the authenticated property tree. */
internal fun ProfileSemanticTree.checkDescription(description: XmlNodeKey) {
    val attributes = core.snapshot.element(description).attributes
    for (attribute in attributes) {
        core.work.selectionVisit()
        val name = attribute.name
        if (
            name.namespaceUri != SCHEMA_INSTANCE_NAMESPACE || name.localName !in schemaInstanceHints
        ) {
            semanticReject("PROPERTY_GRAMMAR")
        }
    }
    val text =
        try {
            core.text(description, DESCRIPTION_MAXIMUM_UTF16_UNITS)
        } catch (failure: SignatureOperationException) {
            if (failure.reason == SignatureRejection.VALUE_LIMIT) {
                semanticUnsupported("DESCRIPTION_LOCAL_LIMIT")
            }
            if (failure.reason == SignatureRejection.STRUCTURE) semanticReject("PROPERTY_GRAMMAR")
            throw failure
        }
    if (attributes.isNotEmpty()) {
        semanticUnsupported("DESCRIPTION_QUALIFIED_ATTRIBUTE_OUTSIDE_SUBSET")
    }
    if (text.isBlank()) semanticUnsupported("DESCRIPTION_BLANK_OUTSIDE_SUBSET")
}
