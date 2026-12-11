package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Checks attribute separators, raw uniqueness and lexical prefix scopes before parsing. */
internal class XmlTagGuard(
    private val cursor: XmlLexicalCursor,
    private val references: XmlReferences,
    private val limits: XmlLimits,
) {
    private val prefixScopes: ArrayDeque<Set<String>> = ArrayDeque()
    var depth: Int = 0
        private set

    var hasRoot: Boolean = false
        private set

    private class Attributes(parentPrefixes: Set<String>) {
        val names: MutableSet<String> = mutableSetOf()
        val required: MutableSet<String> = mutableSetOf()
        val available: MutableSet<String> = parentPrefixes.toMutableSet()
        var count: Int = 0
        var namespaceCount: Int = 0
    }

    fun read() {
        cursor.requireCharacter('<')
        val isClosing = cursor.take('/')
        val elementName = cursor.name(isQualified = true)
        if (isClosing) endTag() else startTag(elementName)
    }

    private fun endTag() {
        cursor.skipWhitespace()
        cursor.requireCharacter('>')
        if (depth == 0) cursor.malformed()
        depth--
        prefixScopes.removeLast()
    }

    private fun startTag(elementName: String) {
        if (depth == 0 && hasRoot) cursor.malformed()
        hasRoot = true
        if (depth >= limits.maxDepth) throw XmlProcessingException(XmlRejection.DEPTH_LIMIT)
        depth++
        val attributes = Attributes(prefixScopes.lastOrNull() ?: setOf("xml"))
        addPrefixOf(name = elementName, prefixes = attributes.required)
        while (!cursor.peek('>') && !cursor.peek('/')) {
            if (!cursor.isAtWhitespace) cursor.malformed()
            cursor.skipWhitespace()
            if (!cursor.peek('>') && !cursor.peek('/')) readAttribute(attributes)
        }
        requirePrefixes(attributes)
        if (cursor.take('/')) {
            cursor.requireCharacter('>')
            depth--
        } else {
            cursor.requireCharacter('>')
            prefixScopes.addLast(attributes.available.toSet())
        }
    }

    private fun readAttribute(attributes: Attributes) {
        val attribute = cursor.name(isQualified = true)
        if (!attributes.names.add(attribute)) {
            throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
        }
        countAttribute(attribute, attributes)
        cursor.skipWhitespace()
        cursor.requireCharacter('=')
        cursor.skipWhitespace()
        val value = references.quotedValue(allowReferences = true)
        if (attribute.startsWith("xmlns:")) {
            if (value.isEmpty()) throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
            attributes.available.add(attribute.substringAfter(':'))
        } else if (attribute != "xmlns") {
            addPrefixOf(name = attribute, prefixes = attributes.required)
        }
    }

    private fun countAttribute(attribute: String, attributes: Attributes) {
        if (attribute == "xmlns" || attribute.startsWith("xmlns:")) {
            if (attributes.namespaceCount >= limits.maxNamespacesPerElement) {
                throw XmlProcessingException(XmlRejection.NAMESPACE_LIMIT)
            }
            attributes.namespaceCount++
        } else {
            if (attributes.count >= limits.maxAttributesPerElement) {
                throw XmlProcessingException(XmlRejection.ATTRIBUTE_LIMIT)
            }
            attributes.count++
        }
    }

    private fun addPrefixOf(name: String, prefixes: MutableSet<String>) {
        val separator = name.indexOf(':')
        if (separator >= 0) prefixes.add(name.substring(startIndex = 0, endIndex = separator))
    }

    private fun requirePrefixes(attributes: Attributes) {
        for (prefix in attributes.required) {
            cursor.checkpoint()
            if (prefix !in attributes.available) {
                throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
            }
        }
    }
}
