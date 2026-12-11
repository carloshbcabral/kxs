package kotlinxmlsigner.internal.opc

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlOctetInput
import kotlinxmlsigner.internal.xml.XmlText

internal enum class OpcMetadataRejection {
    XML,
    SHAPE,
    MEDIA_TYPE,
    DUPLICATE_MEDIA_TYPE,
    MISSING_MEDIA_TYPE,
    INVALID_PART_NAME,
    INVALID_RELATIONSHIP,
    DUPLICATE_RELATIONSHIP,
    MISSING_RELATIONSHIP_SOURCE,
    MISSING_RELATIONSHIP_TARGET,
    UNSUPPORTED_RELATIONSHIP_TARGET,
    INVALID_TRANSFORM_PART,
    INVALID_TRANSFORM_SELECTORS,
    UNSUPPORTED_TRANSFORM_MARKUP,
    TRANSFORM_OUTPUT_LIMIT,
}

internal class OpcMetadataException(
    val reason: OpcMetadataRejection,
    val xmlReason: XmlRejection? = null,
    cause: Throwable? = null,
) : IllegalArgumentException("OPC metadata rejected: " + reason.name, cause)

internal object OpcMetadata {
    private val limits =
        XmlLimits(
            maxInputBytes = 262_144,
            maxDepth = 4,
            maxNodes = 16_384,
            maxAttributesPerElement = 8,
            maxNamespacesPerElement = 16,
            maxTextCharacters = 262_144,
        )

    fun inspect(snapshot: OpcPackageSnapshot, checkpoint: () -> Unit = {}): OpcPackageMetadata {
        checkpoint()
        val mediaTypes =
            OpcMediaTypes.resolve(read(snapshot.copyMediaTypes(), checkpoint), snapshot, checkpoint)
        val relationships = buildList {
            for (part in snapshot.parts()) {
                checkpoint()
                if (part.kind == OpcPartKind.RELATIONSHIPS) {
                    addAll(
                        OpcRelationships.resolve(
                            root = read(part.copyContent(), checkpoint),
                            relationPart = part,
                            snapshot = snapshot,
                            checkpoint = checkpoint,
                        ),
                    )
                }
            }
        }
        checkpoint()
        return OpcPackageMetadata(mediaTypes, relationships)
    }

    private fun read(bytes: ByteArray, checkpoint: () -> Unit): XmlElement =
        elements(readDocument(bytes, checkpoint).children).singleOrNull()
            ?: rejectMetadata(OpcMetadataRejection.SHAPE)

    fun readDocument(
        bytes: ByteArray,
        checkpoint: () -> Unit,
        bounds: XmlLimits = limits,
    ): XmlDocument =
        try {
            if (bytes.size > bounds.maxInputBytes) {
                throw XmlProcessingException(XmlRejection.INPUT_LIMIT)
            }
            XmlOctetInput.read(bytes, bounds, checkpoint)
        } catch (failure: XmlProcessingException) {
            throw OpcMetadataException(OpcMetadataRejection.XML, failure.reason, cause = failure)
        }
}

internal class OpcPackageMetadata(
    private val mediaTypes: Map<String, String>,
    private val relationships: List<OpcRelationship>,
) {
    fun mediaType(part: OpcPart): String? = mediaTypes[part.name]

    fun relationships(): List<OpcRelationship> = relationships.toList()
}

internal fun opcAttributes(element: XmlElement): Map<String, String> = buildMap {
    for ((name, value) in element.attributes) {
        if (name.namespaceUri.isNotEmpty() || put(name.localName, value) != null) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
    }
}

internal fun opcChildren(element: XmlElement): List<XmlElement> = elements(element.children)

private fun elements(children: List<XmlNode>): List<XmlElement> = buildList {
    for (child in children) {
        when (child) {
            is XmlElement -> {
                add(child)
            }
            is XmlComment,
            is XmlInstruction -> {}
            is XmlText -> {
                if (child.value.any { it !in " \t\r\n" }) rejectMetadata(OpcMetadataRejection.SHAPE)
            }
        }
    }
}

internal fun rejectMetadata(reason: OpcMetadataRejection): Nothing =
    throw OpcMetadataException(reason)
