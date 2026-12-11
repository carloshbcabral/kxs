package kotlinxmlsigner.internal.opc

import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

internal data class OpcRelationshipCanonicalization(
    val isCommentsIncluded: Boolean,
    val maxOutputBytes: Int = 262_144,
)

internal object OpcRelationshipTransform {
    private const val XML_DSIG = "http://www.w3.org/2000/09/xmldsig#"
    private const val OPC_SIGNATURE =
        "http://schemas.openxmlformats.org/package/2006/digital-signature"
    private const val ALGORITHM =
        "http://schemas.openxmlformats.org/package/2006/RelationshipTransform"
    private const val RELATIONSHIPS = "http://schemas.openxmlformats.org/package/2006/relationships"
    private const val COMPATIBILITY = "http://schemas.openxmlformats.org/markup-compatibility/2006"

    fun canonicalBytes(
        snapshot: OpcPackageSnapshot,
        part: OpcPart,
        selectorXml: ByteArray,
        options: OpcRelationshipCanonicalization,
        checkpoint: () -> Unit = {},
    ): ByteArray =
        canonicalBytes(
            snapshot = snapshot,
            part = part,
            selectorsElement = readRoot(selectorXml, checkpoint),
            options = options,
            checkpoint = checkpoint,
        )

    fun canonicalBytes(
        snapshot: OpcPackageSnapshot,
        part: OpcPart,
        selectorsElement: XmlElement,
        options: OpcRelationshipCanonicalization,
        checkpoint: () -> Unit = {},
    ): ByteArray {
        require(options.maxOutputBytes >= 0)
        checkpoint()
        if (part.kind != OpcPartKind.RELATIONSHIPS || snapshot.find(part.name) !== part) {
            rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_PART)
        }
        requireSupportedMarkup(listOf(selectorsElement), checkpoint)
        val selectors = selection(selectorsElement, checkpoint)
        val root = readRoot(part.copyContent(), checkpoint)
        val source =
            OpcRelationships.resolve(
                root = root,
                relationPart = part,
                snapshot = snapshot,
                checkpoint = checkpoint,
            )
        val selected =
            source
                .filter { relationship ->
                    checkpoint()
                    asciiPartKey(relationship.id) in selectors.ids ||
                        asciiPartKey(relationship.type) in selectors.types
                }
                .sortedWith { left, right ->
                    checkpoint()
                    compareIds(left = left.id, right = right.id)
                }
        val canonicalRoot =
            XmlElement(
                name = relationName("Relationships"),
                namespaces = listOf(XmlNamespace(prefix = "", uri = RELATIONSHIPS)),
                attributes = emptyList(),
                children =
                    selected.map { relationship ->
                        checkpoint()
                        transformed(relationship)
                    },
            )
        return try {
            CanonicalDocumentWriter.write(
                document = XmlDocument(listOf(canonicalRoot)),
                includeComments = options.isCommentsIncluded,
                maxOutputBytes = options.maxOutputBytes,
                checkpoint = checkpoint,
            )
        } catch (_: CanonicalOutputLimitExceeded) {
            rejectMetadata(OpcMetadataRejection.TRANSFORM_OUTPUT_LIMIT)
        }
    }

    private fun readRoot(bytes: ByteArray, checkpoint: () -> Unit): XmlElement {
        val document = OpcMetadata.readDocument(bytes, checkpoint)
        requireSupportedMarkup(document.children, checkpoint)
        return document.children.filterIsInstance<XmlElement>().singleOrNull()
            ?: rejectMetadata(OpcMetadataRejection.SHAPE)
    }

    private fun requireSupportedMarkup(nodes: List<XmlNode>, checkpoint: () -> Unit) {
        for (node in nodes) {
            checkpoint()
            when (node) {
                is XmlInstruction -> {
                    rejectMetadata(OpcMetadataRejection.UNSUPPORTED_TRANSFORM_MARKUP)
                }
                is XmlElement -> {
                    if (
                        node.name.namespaceUri == COMPATIBILITY ||
                            node.attributes.any { it.name.namespaceUri == COMPATIBILITY }
                    ) {
                        rejectMetadata(OpcMetadataRejection.UNSUPPORTED_TRANSFORM_MARKUP)
                    }
                    requireSupportedMarkup(node.children, checkpoint)
                }
                is XmlComment,
                is XmlText -> {}
            }
        }
    }

    private fun selection(transform: XmlElement, checkpoint: () -> Unit): Selection {
        if (
            transform.name.namespaceUri != XML_DSIG ||
                transform.name.localName != "Transform" ||
                opcAttributes(transform) != mapOf("Algorithm" to ALGORITHM)
        ) {
            rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS)
        }
        val selectors = opcChildren(transform)
        if (selectors.isEmpty()) rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS)
        val ids = HashSet<String>()
        val types = HashSet<String>()
        for (selector in selectors) {
            checkpoint()
            if (selector.name.namespaceUri != OPC_SIGNATURE || opcChildren(selector).isNotEmpty()) {
                rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS)
            }
            val attributes = opcAttributes(selector)
            if (attributes.size != 1) {
                rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS)
            }
            when (selector.name.localName) {
                "RelationshipReference" -> ids.add(selectorValue(attributes, "SourceId"))
                "RelationshipsGroupReference" -> types.add(selectorValue(attributes, "SourceType"))
                else -> rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS)
            }
        }
        return Selection(ids, types)
    }

    private fun selectorValue(attributes: Map<String, String>, key: String): String =
        asciiPartKey(
            attributes[key] ?: rejectMetadata(OpcMetadataRejection.INVALID_TRANSFORM_SELECTORS),
        )

    private data class Selection(val ids: Set<String>, val types: Set<String>)

    private fun transformed(value: OpcRelationship): XmlElement {
        val mode =
            when (value.targetMode) {
                OpcRelationshipTargetMode.INTERNAL -> "Internal"
                OpcRelationshipTargetMode.EXTERNAL -> "External"
            }
        return XmlElement(
            name = relationName("Relationship"),
            namespaces = emptyList(),
            attributes =
                listOf(
                    attribute(name = "Id", value = value.id),
                    attribute(name = "Target", value = value.lexicalTarget),
                    attribute(name = "TargetMode", value = mode),
                    attribute(name = "Type", value = value.type),
                ),
            children = emptyList(),
        )
    }

    private fun attribute(name: String, value: String): XmlAttribute =
        XmlAttribute(XmlName(namespaceUri = "", localName = name, prefix = ""), value)

    private fun relationName(name: String): XmlName =
        XmlName(namespaceUri = RELATIONSHIPS, localName = name, prefix = "")

    private fun compareIds(left: String, right: String): Int {
        var leftOffset = 0
        var rightOffset = 0
        while (leftOffset < left.length && rightOffset < right.length) {
            val first = left.codePointAt(leftOffset)
            val second = right.codePointAt(rightOffset)
            if (first != second) return first.compareTo(second)
            leftOffset += Character.charCount(first)
            rightOffset += Character.charCount(second)
        }
        return (left.length - leftOffset).compareTo(right.length - rightOffset)
    }
}
