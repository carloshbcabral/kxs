package kotlinxmlsigner.internal.creation

import java.time.Instant
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.saml.METADATA_NAMESPACE
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlElement

/** Shared identity, timestamp shape, and final owner binding for direct SAML signatures. */
internal class SamlCreationSupport(private val work: XmlSelectionWork) {
    fun target(
        source: XmlSnapshot,
        rootName: XmlExpandedName,
        slot: (XmlElement, XmlElement?) -> Int,
    ): EnvelopedCreationTarget {
        val root = source.element(source.rootKey)
        val uri = referenceUri(source, rootName)
        return EnvelopedCreationTarget(
            uri = uri,
            insertion = slot(root, null),
            validateFinal = { final, result ->
                verifyFinal(
                    source = final,
                    result = result,
                    expectedUri = uri,
                    rootName = rootName,
                    slot = slot,
                )
            },
        )
    }

    private fun referenceUri(source: XmlSnapshot, rootName: XmlExpandedName): String {
        val root = source.element(source.rootKey)
        if (
            !isSamlElement(
                root,
                namespace = rootName.namespaceUri,
                localName = rootName.localName,
            )
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (rootName.namespaceUri != METADATA_NAMESPACE) {
            if (attribute(root, "Version") != "2.0") rejectSignature(SignatureRejection.STRUCTURE)
            checkIssueInstant(attribute(root, "IssueInstant"))
        }
        val id = attribute(root, "ID") ?: rejectSignature(SignatureRejection.STRUCTURE)
        if (id.length >= work.limits.maxUriUtf8Bytes) {
            rejectReference(XmlReferenceRejection.REFERENCE_LIMIT)
        }
        if (source.findId(id) != source.rootKey) {
            rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
        }
        val uri = "#$id"
        val parsed = XmlReferenceSelection.describe(present = true, value = uri, work = work)
        if (parsed.form != XmlReferenceForm.SHORTHAND || parsed.targetId != id) {
            rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        }
        return uri
    }

    private fun verifyFinal(
        source: XmlSnapshot,
        result: SignatureEngineResult,
        expectedUri: String,
        rootName: XmlExpandedName,
        slot: (XmlElement, XmlElement?) -> Int,
    ) {
        val uri = referenceUri(source, rootName)
        val root = source.element(source.rootKey)
        val owner = source.element(result.shape.signature)
        if (root.children.getOrNull(slot(root, owner)) !== owner) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        val reference = result.shape.references.single()
        val expectedTransforms =
            listOf(SignatureAlgorithms.ENVELOPED, SignatureAlgorithms.EXCLUSIVE)
        if (
            uri != expectedUri ||
                reference.uri != expectedUri ||
                reference.transforms.map { it.algorithm } != expectedTransforms
        ) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
    }

    private fun checkIssueInstant(value: String?) {
        if (value == null || value.length > MAXIMUM_INSTANT_CHARACTERS || !value.endsWith('Z')) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        try {
            Instant.parse(value)
        } catch (_: DateTimeParseException) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }

    fun attribute(element: XmlElement, name: String): String? =
        element.attributes
            .firstOrNull { attribute ->
                work.selectionVisit()
                attribute.name.namespaceUri.isEmpty() && attribute.name.localName == name
            }
            ?.value

    private companion object {
        const val MAXIMUM_INSTANT_CHARACTERS = 64
    }
}

internal const val SAML_CREATION_ASSERTION_NS: String = "urn:oasis:names:tc:SAML:2.0:assertion"

internal fun isSamlElement(element: XmlElement?, namespace: String, localName: String): Boolean =
    element != null && element.name.namespaceUri == namespace && element.name.localName == localName
