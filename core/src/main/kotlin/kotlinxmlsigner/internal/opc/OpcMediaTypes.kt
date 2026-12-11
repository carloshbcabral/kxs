package kotlinxmlsigner.internal.opc

import kotlinxmlsigner.internal.xml.XmlElement

internal const val OPC_RELATIONSHIPS_MEDIA_TYPE: String =
    "application/vnd.openxmlformats-package.relationships+xml"

internal object OpcMediaTypes {
    private const val NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types"
    private val extensionPattern = Regex("""(?:[A-Za-z0-9_~!$&'()*+,=:@-]|%[A-Fa-f0-9]{2})+""")
    private val parameterFree =
        setOf(
            OPC_RELATIONSHIPS_MEDIA_TYPE,
            "application/vnd.openxmlformats-package.core-properties+xml",
            "application/vnd.openxmlformats-package.digital-signature-certificate",
            "application/vnd.openxmlformats-package.digital-signature-origin",
            "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml",
        )

    fun resolve(
        root: XmlElement,
        snapshot: OpcPackageSnapshot,
        checkpoint: () -> Unit,
    ): Map<String, String> {
        if (
            root.name.namespaceUri != NAMESPACE ||
                root.name.localName != "Types" ||
                opcAttributes(root).isNotEmpty()
        ) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
        val entries = opcChildren(root)
        if (entries.isEmpty()) rejectMetadata(OpcMetadataRejection.SHAPE)
        val defaults = HashMap<String, String>()
        val overrides = HashMap<String, String>()
        for (entry in entries) {
            checkpoint()
            if (entry.name.namespaceUri != NAMESPACE || opcChildren(entry).isNotEmpty()) {
                rejectMetadata(OpcMetadataRejection.SHAPE)
            }
            val attributes = opcAttributes(entry)
            val value = attributes["ContentType"] ?: rejectMetadata(OpcMetadataRejection.SHAPE)
            checkMediaType(value)
            when (entry.name.localName) {
                "Default" -> addDefault(attributes, defaults, value)
                "Override" ->
                    addOverride(
                        attributes = attributes,
                        overrides = overrides,
                        snapshot = snapshot,
                        value = value,
                    )
                else -> rejectMetadata(OpcMetadataRejection.SHAPE)
            }
        }
        return resolveParts(
            snapshot = snapshot,
            defaults = defaults,
            overrides = overrides,
            checkpoint = checkpoint,
        )
    }

    private fun resolveParts(
        snapshot: OpcPackageSnapshot,
        defaults: Map<String, String>,
        overrides: Map<String, String>,
        checkpoint: () -> Unit,
    ): Map<String, String> {
        val resolved = LinkedHashMap<String, String>()
        for (part in snapshot.parts()) {
            checkpoint()
            val extension = part.name.substringAfterLast('/').substringAfterLast('.', "")
            val declared = overrides[asciiPartKey(part.name)] ?: defaults[asciiPartKey(extension)]
            val mediaType =
                if (part.kind == OpcPartKind.RELATIONSHIPS) {
                    if (
                        declared != null && asciiPartKey(declared) != OPC_RELATIONSHIPS_MEDIA_TYPE
                    ) {
                        rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
                    }
                    declared ?: OPC_RELATIONSHIPS_MEDIA_TYPE
                } else {
                    val type = declared ?: rejectMetadata(OpcMetadataRejection.MISSING_MEDIA_TYPE)
                    if (asciiPartKey(type) == OPC_RELATIONSHIPS_MEDIA_TYPE) {
                        rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
                    }
                    type
                }
            resolved[part.name] = mediaType
        }
        return resolved
    }

    private fun addDefault(
        attributes: Map<String, String>,
        defaults: MutableMap<String, String>,
        value: String,
    ) {
        val extension = attributes["Extension"] ?: rejectMetadata(OpcMetadataRejection.SHAPE)
        if (attributes.size != 2 || !extensionPattern.matches(extension)) {
            rejectMetadata(OpcMetadataRejection.SHAPE)
        }
        if (defaults.putIfAbsent(asciiPartKey(extension), value) != null) {
            rejectMetadata(OpcMetadataRejection.DUPLICATE_MEDIA_TYPE)
        }
    }

    private fun addOverride(
        attributes: Map<String, String>,
        overrides: MutableMap<String, String>,
        snapshot: OpcPackageSnapshot,
        value: String,
    ) {
        val name = attributes["PartName"] ?: rejectMetadata(OpcMetadataRejection.SHAPE)
        if (attributes.size != 2) rejectMetadata(OpcMetadataRejection.SHAPE)
        val part =
            try {
                snapshot.find(name)
            } catch (_: OpcPackageException) {
                rejectMetadata(OpcMetadataRejection.INVALID_PART_NAME)
            }
        if (part == null) rejectMetadata(OpcMetadataRejection.SHAPE)
        if (overrides.putIfAbsent(asciiPartKey(part.name), value) != null) {
            rejectMetadata(OpcMetadataRejection.DUPLICATE_MEDIA_TYPE)
        }
    }

    private fun checkMediaType(value: String) {
        val cursor = MediaTypeCursor(value)
        val type = cursor.token()
        cursor.expect('/')
        val subtype = cursor.token()
        val baseType = asciiPartKey("$type/$subtype")
        val parameters = HashSet<String>()
        while (!cursor.atEnd()) {
            if (baseType in parameterFree) rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
            cursor.skipOptionalWhitespace()
            cursor.expect(';')
            cursor.skipOptionalWhitespace()
            if (!parameters.add(asciiPartKey(cursor.token()))) {
                rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
            }
            cursor.expect('=')
            cursor.parameterValue()
        }
    }

    private class MediaTypeCursor(private val value: String) {
        private var position = 0

        fun atEnd(): Boolean = position == value.length

        fun token(): String {
            val start = position
            while (!atEnd() && value[position].isTokenCharacter()) position++
            if (position == start) rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
            return value.substring(startIndex = start, endIndex = position)
        }

        fun expect(character: Char) {
            if (atEnd() || value[position] != character) {
                rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
            }
            position++
        }

        fun skipOptionalWhitespace() {
            while (!atEnd() && value[position] in " \t") position++
        }

        fun parameterValue() {
            if (atEnd() || value[position] != '"') {
                token()
                return
            }
            position++
            while (!atEnd()) {
                val character = value[position++]
                when {
                    character == '"' -> return
                    character == '\\' -> escapedCharacter()
                    character == '\t' || character in ' '..'~' || character in '\u00a0'..'\u00ff' ->
                        Unit
                    else -> rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
                }
            }
            rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
        }

        private fun escapedCharacter() {
            if (atEnd() || (value[position] != '\t' && value[position] !in ' '..'~')) {
                rejectMetadata(OpcMetadataRejection.MEDIA_TYPE)
            }
            position++
        }
    }
}

private fun Char.isTokenCharacter(): Boolean =
    this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9' || this in "!#$%&'*+.^_\u0060|~-"
