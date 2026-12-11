package kotlinxmlsigner.internal.xades

import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.mime.BoundedMimeDisposition
import kotlinxmlsigner.internal.mime.BoundedMimeLexical
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val DATE_COMPONENT_CHARACTERS = 10
private const val DESCRIPTION_ELEMENT = "Description"
private const val MIME_TYPE_ELEMENT = "MimeType"
private const val OBJECT_IDENTIFIER_ELEMENT = "ObjectIdentifier"

internal class ProfileSemanticProperties(private val tree: ProfileSemanticTree) {
    fun signatureProperties(
        properties: XmlNodeKey,
        signedProfile: XadesSignedProfile,
    ): XmlNodeKey {
        val profile = signedProfile.base
        tree.sequence(properties, listOf("SignedSignatureProperties", "SignedDataObjectProperties"))
        val signature = tree.one(properties, "SignedSignatureProperties")
        tree.attributes(signature, setOf("Id"))
        val children = tree.children(signature)
        if (
            profile == XmlXadesProfile.BASELINE_B_B &&
                children.any {
                    tree.named(it, "SignerRole") || tree.named(it, "SignatureProductionPlace")
                }
        ) {
            semanticReject("BASELINE_DEPRECATED_PROPERTY")
        }
        val baseFields = listOf("SigningTime", "SigningCertificate", "SigningCertificateV2")
        val fields =
            if (signedProfile.explicitPolicy != null) {
                baseFields + "SignaturePolicyIdentifier"
            } else {
                baseFields
            }
        tree.sequence(signature, fields)
        return signature
    }

    fun signingTime(signature: XmlNodeKey, profile: XmlXadesProfile): String? {
        val times = tree.children(signature).filter { tree.named(it, "SigningTime") }
        if (times.isEmpty()) {
            if (profile == XmlXadesProfile.BASELINE_B_B) {
                semanticReject("BASELINE_SIGNING_TIME_MISSING")
            }
            return null
        }
        if (times.size != 1) {
            semanticReject("SIGNING_TIME_CARDINALITY")
        }
        tree.attributes(times.single(), emptySet())
        val text = tree.text(times.single(), 128).trim()
        if (text.startsWith("0000-")) {
            semanticReject("SIGNING_TIME_YEAR_ZERO")
        }
        // A documented ISO subset, not a replacement implementation of the xsd:dateTime grammar.
        if (
            !Regex(
                    "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})?",
                )
                .matches(text)
        ) {
            semanticUnsupported("SIGNING_TIME_LEXICAL_OUTSIDE_SUBSET")
        }
        try {
            if (
                text.endsWith('Z') ||
                    text.drop(DATE_COMPONENT_CHARACTERS).contains('+') ||
                    text.drop(DATE_COMPONENT_CHARACTERS).contains('-')
            ) {
                val time = OffsetDateTime.parse(text)
                if (profile == XmlXadesProfile.BASELINE_B_B && time.offset.totalSeconds != 0) {
                    semanticReject("BASELINE_SIGNING_TIME_NOT_UTC")
                }
            } else {
                LocalDateTime.parse(text)
                if (profile == XmlXadesProfile.BASELINE_B_B) {
                    semanticReject("BASELINE_SIGNING_TIME_ZONE_MISSING")
                }
            }
        } catch (_: DateTimeParseException) {
            semanticReject("SIGNING_TIME_INVALID")
        }
        return text
    }

    fun dataObjects(parts: ProfileSemanticParts, profile: XmlXadesProfile) {
        val containers =
            tree.children(parts.properties).filter { tree.named(it, "SignedDataObjectProperties") }
        if (containers.isEmpty()) {
            if (profile == XmlXadesProfile.BASELINE_B_B) {
                semanticReject("BASELINE_DATA_OBJECT_FORMAT_MISSING")
            }
            return
        }
        if (containers.size != 1) {
            semanticReject("DATA_OBJECT_PROPERTIES_CARDINALITY")
        }
        val container = containers.single()
        tree.attributes(container, setOf("Id"))
        val formats = tree.children(container)
        if (formats.any { !tree.named(it, "DataObjectFormat") }) {
            semanticUnsupported("OTHER_DATA_OBJECT_PROPERTIES")
        }
        if (formats.size != 1) {
            if (formats.isEmpty() && profile == XmlXadesProfile.CLASSIC_BES) {
                return
            }
            semanticReject("DATA_OBJECT_FORMAT_CARDINALITY")
        }
        val format = formats.single()
        val referenceId =
            tree.attributes(parts.dataReference.reference.element, setOf("URI", "Id", "Type"))["Id"]
                ?: semanticReject("DATA_REFERENCE_ID_MISSING")
        if (
            tree.attributes(format, setOf("ObjectReference"))["ObjectReference"] != "#$referenceId"
        ) {
            semanticReject("DATA_OBJECT_REFERENCE_MISMATCH")
        }
        val fields =
            tree.sequence(
                format,
                listOf(
                    DESCRIPTION_ELEMENT,
                    OBJECT_IDENTIFIER_ELEMENT,
                    MIME_TYPE_ELEMENT,
                    "Encoding",
                ),
            )
        requireFormatDescription(fields, profile)
        fields
            .firstOrNull { tree.named(it, DESCRIPTION_ELEMENT) }
            ?.let { tree.checkDescription(it) }
        fields.firstOrNull { tree.named(it, MIME_TYPE_ELEMENT) }?.let(::checkMime)
        if (
            fields.any { tree.named(it, OBJECT_IDENTIFIER_ELEMENT) || tree.named(it, "Encoding") }
        ) {
            semanticUnsupported("OPTIONAL_DATA_FORMAT_FIELDS")
        }
    }

    private fun requireFormatDescription(fields: List<XmlNodeKey>, profile: XmlXadesProfile) {
        val hasMime = fields.any { tree.named(it, MIME_TYPE_ELEMENT) }
        if (profile == XmlXadesProfile.BASELINE_B_B && !hasMime) {
            semanticReject("BASELINE_MIME_TYPE_MISSING")
        }
        if (
            !hasMime &&
                fields.none {
                    tree.named(it, DESCRIPTION_ELEMENT) || tree.named(it, OBJECT_IDENTIFIER_ELEMENT)
                }
        ) {
            semanticReject("DATA_OBJECT_FORMAT_DESCRIPTION_MISSING")
        }
    }

    private fun checkMime(mime: XmlNodeKey) {
        tree.attributes(mime, emptySet())
        val text = tree.text(mime, BoundedMimeLexical.MAXIMUM_CHARACTERS)
        if (text.isBlank()) {
            semanticReject("EMPTY_MIME_TYPE")
        }
        when (BoundedMimeLexical.classify(text)) {
            BoundedMimeDisposition.SUPPORTED_LEXICAL_MINIMUM -> Unit
            BoundedMimeDisposition.LEXICAL_REJECTED -> semanticReject("MIME_TYPE_LEXICAL")
            BoundedMimeDisposition.UNSUPPORTED ->
                semanticUnsupported("MIME_TYPE_LEXICAL_OUTSIDE_SUBSET")
            BoundedMimeDisposition.LIMIT_REJECTED -> semanticReject("MIME_TYPE_LOCAL_LIMIT")
            BoundedMimeDisposition.XML_BOUNDARY_REJECTED ->
                semanticReject("MIME_TYPE_XML_CHARACTER")
        }
    }
}
