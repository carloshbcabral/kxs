package kotlinxmlsigner.internal.opc

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNames

internal enum class OpcRelationshipTargetMode {
    INTERNAL,
    EXTERNAL,
}

internal data class OpcRelationship(
    val id: String,
    val type: String,
    val lexicalTarget: String,
    val sourceName: String?,
    val targetMode: OpcRelationshipTargetMode,
    val target: OpcPart?,
)

internal object OpcRelationships {
    private const val NAMESPACE = "http://schemas.openxmlformats.org/package/2006/relationships"
    private const val ROOT_RELATIONSHIPS = "/_rels/.rels"
    private const val RELATIONSHIPS_SUFFIX = ".rels"
    private val requiredAttributes = setOf("Id", "Type", "Target")
    private val allowedAttributes = requiredAttributes + "TargetMode"

    fun resolve(
        root: XmlElement,
        relationPart: OpcPart,
        snapshot: OpcPackageSnapshot,
        checkpoint: () -> Unit,
    ): List<OpcRelationship> {
        if (!root.isRelationshipsElement("Relationships") || opcAttributes(root).isNotEmpty()) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
        val source = sourceName(relationPart, snapshot)
        val ids = HashSet<String>()
        return opcChildren(root).map { child ->
            checkpoint()
            val relationship =
                resolveRelationship(
                    element = child,
                    source = source,
                    snapshot = snapshot,
                    checkpoint = checkpoint,
                )
            if (!ids.add(relationship.id)) {
                rejectMetadata(OpcMetadataRejection.DUPLICATE_RELATIONSHIP)
            }
            relationship
        }
    }

    private fun sourceName(part: OpcPart, snapshot: OpcPackageSnapshot): String? {
        val key = asciiPartKey(part.name)
        if (part.kind != OpcPartKind.RELATIONSHIPS) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
        if (key == ROOT_RELATIONSHIPS) return null

        val directory = part.name.substringBeforeLast('/').substringBeforeLast('/')
        val leaf = part.name.substringAfterLast('/').dropLast(RELATIONSHIPS_SUFFIX.length)
        if (leaf.isEmpty()) rejectMetadata(OpcMetadataRejection.MISSING_RELATIONSHIP_SOURCE)
        val source =
            lookup(directory + "/" + leaf, snapshot)
                ?: rejectMetadata(OpcMetadataRejection.MISSING_RELATIONSHIP_SOURCE)
        if (source.kind == OpcPartKind.RELATIONSHIPS) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
        return source.name
    }

    private fun resolveRelationship(
        element: XmlElement,
        source: String?,
        snapshot: OpcPackageSnapshot,
        checkpoint: () -> Unit,
    ): OpcRelationship {
        if (!element.isRelationshipsElement("Relationship") || opcChildren(element).isNotEmpty()) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
        val attributes = opcAttributes(element)
        if (
            !attributes.keys.containsAll(requiredAttributes) ||
                !allowedAttributes.containsAll(attributes.keys)
        ) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
        val id = attributes.getValue("Id").trim(' ', '\t', '\n', '\r')
        try {
            XmlNames.requireNcName(id, checkpoint)
        } catch (_: XmlProcessingException) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
        val type = attributes.getValue("Type")
        parseIri(type)
        val lexicalTarget = attributes.getValue("Target")
        val reference = parseIri(lexicalTarget)
        val mode =
            when (attributes["TargetMode"]) {
                null,
                "Internal" -> OpcRelationshipTargetMode.INTERNAL
                "External" -> OpcRelationshipTargetMode.EXTERNAL
                else -> rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
            }
        val target =
            when (mode) {
                OpcRelationshipTargetMode.INTERNAL ->
                    resolveInternal(
                        reference = reference,
                        source = source,
                        snapshot = snapshot,
                        checkpoint = checkpoint,
                    )
                OpcRelationshipTargetMode.EXTERNAL -> null
            }
        return OpcRelationship(
            id = id,
            type = type,
            lexicalTarget = lexicalTarget,
            sourceName = source,
            targetMode = mode,
            target = target,
        )
    }

    private fun parseIri(value: String): URI {
        if (value.isEmpty()) rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        return try {
            URI(value)
        } catch (_: URISyntaxException) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
    }

    private fun resolveInternal(
        reference: URI,
        source: String?,
        snapshot: OpcPackageSnapshot,
        checkpoint: () -> Unit,
    ): OpcPart {
        if (
            hasAuthority(reference) || reference.rawQuery != null || reference.rawFragment != null
        ) {
            rejectMetadata(OpcMetadataRejection.UNSUPPORTED_RELATIONSHIP_TARGET)
        }

        val segments = resolvePath(reference.rawPath, source, checkpoint)
        val target =
            lookup(segments.joinToString(separator = "/", prefix = "/"), snapshot)
                ?: rejectMetadata(OpcMetadataRejection.MISSING_RELATIONSHIP_TARGET)
        if (target.kind == OpcPartKind.RELATIONSHIPS) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
        return target
    }

    private fun hasAuthority(reference: URI): Boolean =
        reference.isAbsolute ||
            reference.toString().startsWith("//") ||
            reference.rawAuthority != null

    private fun resolvePath(path: String, source: String?, checkpoint: () -> Unit): List<String> {
        val segments =
            if (path.startsWith('/') || source == null) {
                mutableListOf<String>()
            } else {
                source.substring(1).split('/').dropLast(1).toMutableList()
            }
        val referenceSegments = path.removePrefix("/").split('/')
        val finalSegment = referenceSegments.last()
        if (finalSegment.isEmpty() || finalSegment == "." || finalSegment == "..") {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }
        for (segment in referenceSegments) {
            checkpoint()
            when (segment) {
                "" -> {
                    rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
                }
                "." -> {}
                ".." -> {
                    if (segments.isEmpty()) {
                        rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
                    }
                    segments.removeAt(segments.lastIndex)
                }
                else -> {
                    validateRelationshipPartName("/" + segment)
                    segments.add(segment)
                }
            }
        }

        return segments
    }

    private fun lookup(name: String, snapshot: OpcPackageSnapshot): OpcPart? =
        try {
            snapshot.find(name)
        } catch (_: OpcPackageException) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }

    private fun validateRelationshipPartName(name: String): String =
        try {
            validatePartName(name)
        } catch (_: OpcPackageException) {
            rejectMetadata(OpcMetadataRejection.INVALID_RELATIONSHIP)
        }

    private fun XmlElement.isRelationshipsElement(localName: String): Boolean =
        name.namespaceUri == NAMESPACE && name.localName == localName
}
